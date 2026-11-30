//! Execution of Osaka blocks with risevm in place of evm2, behind the `risevm` feature.
//!
//! risevm runs exactly one spec, Osaka, so [`start_block`] takes a block only when its spec is
//! Osaka and leaves every other block to evm2. It reads state through the evm2 database the evm2
//! executor would have read, and returns evm2's [`BundleState`](evm2_state::BundleState), so the
//! rest of reth cannot tell which EVM executed a block.
//!
//! The block-level steps are evm2's Ethereum executor's at Osaka: the EIP-2935 and EIP-4788
//! system calls before the transactions (made by [`BlockExecutor::new`]), then EIP-6110 deposit
//! requests from the receipts, the withdrawals, and the EIP-7002 and EIP-7251 request system
//! calls, in that order.
//!
//! Bytecode crosses between the two EVMs as raw bytes, so each executor analyzes the code it
//! loads again; risevm keeps it for the rest of the block.

use alloc::{boxed::Box, format, string::String, vec::Vec};
use alloy_consensus::transaction::Recovered;
use alloy_eips::{
    eip4895::Withdrawal,
    eip7002::{WITHDRAWAL_REQUEST_PREDEPLOY_ADDRESS, WITHDRAWAL_REQUEST_TYPE},
    eip7251::{CONSOLIDATION_REQUEST_PREDEPLOY_ADDRESS, CONSOLIDATION_REQUEST_TYPE},
};
use alloy_primitives::{map::AddressMap, Address, Bytes, B256, KECCAK256_EMPTY, U256};
use core::{any::Any, fmt};
use evm2::{
    block::{
        bundle_state as evm2_state,
        ethereum::execution::{
            block_requests_from_receipts, BlockExecutionContext, BlockSystemCalls,
        },
        AccountUpdate, StateUpdate,
    },
    bytecode::Bytecode as Evm2Bytecode,
    evm::{AccountInfo as Evm2AccountInfo, DynDatabase},
    DatabaseError, SpecId,
};
use reth_chainspec::EthChainSpec;
use reth_ethereum_primitives::{EthPrimitives, Receipt, TransactionSigned};
use reth_evm::{
    execute::{map_database_error, GasOutput},
    BlockExecutionError, BlockValidationError, ExternalBlockExecution, InvalidTxError,
};
use reth_execution_types::{BlockExecutionOutput, BlockExecutionResult};
use risevm::{
    context::{
        result::{EVMError, InvalidTransaction, ResultAndState},
        RiseBlock, RiseTx, RiseVM,
    },
    database::{
        self as rise_state, states::AccountInfoRevert, DBErrorMarker, Database, DatabaseCommit,
    },
    handler::{BlockExecutor, BlockTransactionError},
    state::{AccountInfo, Bytecode},
};

/// Starts executing a block on top of `db`, the parent block's state, or returns `None` if its
/// spec is not Osaka.
///
/// `block` and `chain_id` are the block's evm2 environment and `ctx` its execution context, as the
/// evm2 executor would receive them.
pub(crate) fn start_block<'a, E>(
    chain_spec: &impl EthChainSpec,
    db: Box<dyn DynDatabase + 'a>,
    spec: SpecId,
    block: &evm2::env::BlockEnvExt<E>,
    chain_id: u64,
    ctx: &crate::EthBlockExecutionCtx<'_>,
) -> Option<Result<Box<dyn ExternalBlockExecution<EthPrimitives> + 'a>, BlockExecutionError>> {
    if spec != SpecId::OSAKA {
        return None
    }
    let block = RiseBlock {
        number: block.number,
        beneficiary: block.beneficiary,
        timestamp: block.timestamp,
        gas_limit: block.gas_limit.saturating_to(),
        basefee: block.basefee.saturating_to(),
        prevrandao: B256::from(block.prevrandao.to_be_bytes()),
        blob_gasprice: block.blob_basefee.saturating_to(),
    };
    let deposit_contract_address = chain_spec.deposit_contract().map(|contract| contract.address);
    Some(
        RiseBlockExecution::new(db, block, chain_id, ctx, deposit_contract_address)
            .map(|execution| Box::new(execution) as _),
    )
}

/// An Osaka block executing on risevm.
struct RiseBlockExecution<'a> {
    executor: BlockExecutor<RiseDb<'a>>,
    receipts: Vec<Receipt>,
    blob_gas_used: u64,
    parent_hash: B256,
    parent_beacon_block_root: B256,
    deposit_contract_address: Option<Address>,
    /// The block's withdrawals in wei, summed per address.
    withdrawals: AddressMap<U256>,
}

impl<'a> RiseBlockExecution<'a> {
    /// Applies the pre-execution system calls, leaving the block ready for its transactions.
    fn new(
        db: Box<dyn DynDatabase + 'a>,
        block: RiseBlock,
        chain_id: u64,
        ctx: &crate::EthBlockExecutionCtx<'_>,
        deposit_contract_address: Option<Address>,
    ) -> Result<Self, BlockExecutionError> {
        let parent_beacon_block_root = ctx
            .parent_beacon_block_root
            .ok_or(BlockValidationError::MissingParentBeaconBlockRoot)?;

        let mut withdrawals = AddressMap::<U256>::default();
        for withdrawal in ctx.withdrawals.as_deref().unwrap_or_default() {
            let Withdrawal { address, .. } = *withdrawal;
            *withdrawals.entry(address).or_default() += withdrawal.amount_wei();
        }

        let executor = BlockExecutor::new(
            RiseDb(db),
            chain_id,
            block,
            Some(ctx.parent_hash),
            parent_beacon_block_root,
            false,
        )
        .map_err(|error| evm_error(error, None))?;

        Ok(Self {
            executor,
            receipts: Vec::with_capacity(ctx.tx_count_hint.unwrap_or_default()),
            blob_gas_used: 0,
            parent_hash: ctx.parent_hash,
            parent_beacon_block_root,
            deposit_contract_address,
            withdrawals,
        })
    }
}

impl ExternalBlockExecution<EthPrimitives> for RiseBlockExecution<'_> {
    fn execute_transaction(
        &mut self,
        transaction: Recovered<&TransactionSigned>,
    ) -> Result<GasOutput, BlockExecutionError> {
        let (tx, signer) = (*transaction.inner(), transaction.signer());
        let rise_tx =
            RiseTx::from_transaction(tx, signer, None).map_err(BlockValidationError::other)?;
        let blob_gas = rise_tx.total_blob_gas();
        let block_gas_used = self.executor.gas_used();

        let executed = self.executor.execute_transaction(rise_tx).map_err(|error| match error {
            BlockTransactionError::GasLimitExceeded {
                transaction_gas_limit,
                block_available_gas,
            } => BlockValidationError::TransactionGasLimitMoreThanAvailableBlockGas {
                transaction_gas_limit,
                block_available_gas,
            }
            .into(),
            BlockTransactionError::Evm(error) => evm_error(error, Some(*tx.tx_hash())),
        })?;
        self.blob_gas_used += blob_gas;
        // risevm adds each executed transaction's gas to the block's.
        let tx_gas_used = self.executor.gas_used() - block_gas_used;

        self.receipts.push(Receipt {
            tx_type: tx.tx_type(),
            success: executed.receipt.status.coerce_status(),
            cumulative_gas_used: executed.receipt.cumulative_gas_used,
            logs: executed.receipt.logs,
        });
        // Blocks before Amsterdam meter one gas dimension, and it is all regular gas.
        Ok(GasOutput::new(tx_gas_used, 0))
    }

    fn receipts(&self) -> &[Receipt] {
        &self.receipts
    }

    fn finish(
        self: Box<Self>,
        state_hook: Option<&mut dyn FnMut(StateUpdate)>,
    ) -> Result<BlockExecutionOutput<Receipt>, BlockExecutionError> {
        let Self {
            mut executor,
            receipts,
            blob_gas_used,
            parent_hash,
            parent_beacon_block_root,
            deposit_contract_address,
            withdrawals,
        } = *self;

        // EIP-6110: deposit requests come from the deposit contract's logs.
        let context = BlockExecutionContext {
            system_calls: BlockSystemCalls {
                parent_hash,
                parent_beacon_block_root: Some(parent_beacon_block_root),
            },
            ommers: None,
            withdrawals: None,
            deposit_contract_address,
        };
        let mut requests = block_requests_from_receipts(SpecId::OSAKA, context, &receipts)?;
        let gas_used = executor.gas_used();
        let evm = &mut executor.evm;

        // EIP-4895: withdrawals credit their addresses after the transactions. A zero amount still
        // touches its account, which EIP-161 then removes if empty, as evm2 does.
        for (address, amount) in withdrawals {
            evm.ctx
                .journal
                .balance_incr(address, amount)
                .map_err(|error| evm_error(EVMError::Database(error), None))?;
        }
        let state = evm.finalize();
        evm.commit(&state);

        // EIP-7002 and EIP-7251: a request contract call that fails makes the block invalid.
        let withdrawal_requests = request_system_call(evm, WITHDRAWAL_REQUEST_PREDEPLOY_ADDRESS)?
            .map_err(|message| {
            BlockValidationError::WithdrawalRequestsContractCall { message }
        })?;
        requests
            .push_request_with_type(WITHDRAWAL_REQUEST_TYPE, withdrawal_requests.iter().copied());
        let consolidation_requests =
            request_system_call(evm, CONSOLIDATION_REQUEST_PREDEPLOY_ADDRESS)?.map_err(
                |message| BlockValidationError::ConsolidationRequestsContractCall { message },
            )?;
        requests.push_request_with_type(
            CONSOLIDATION_REQUEST_TYPE,
            consolidation_requests.iter().copied(),
        );

        let bundle = to_evm2_bundle(executor.into_state().take_bundle());
        if let Some(state_hook) = state_hook {
            state_hook(state_update(&bundle));
        }

        Ok(BlockExecutionOutput::new(
            BlockExecutionResult { receipts, requests, gas_used, blob_gas_used },
            bundle,
        ))
    }
}

/// Calls a request contract from the system address and commits what it changed, returning its
/// output, or the reason the call failed as the inner error.
fn request_system_call<DB: Database<Error = RiseDbError> + DatabaseCommit>(
    evm: &mut RiseVM<DB>,
    address: Address,
) -> Result<Result<Bytes, String>, BlockExecutionError> {
    let ResultAndState { result, state } =
        evm.system_call(address, Bytes::new()).map_err(|error| evm_error(error, None))?;
    if !result.is_success() {
        return Ok(Err(format!("{result:?}")))
    }
    evm.commit(&state);
    Ok(Ok(result.into_output().unwrap_or_default()))
}

/// Maps a risevm error to the block error evm2 raises for it. `hash` is the transaction's, or
/// `None` for a system call.
fn evm_error(error: EVMError<RiseDbError>, hash: Option<B256>) -> BlockExecutionError {
    match error {
        EVMError::Transaction(error) => match hash {
            Some(hash) => {
                BlockValidationError::InvalidTx { hash, error: Box::new(RiseInvalidTx(error)) }
                    .into()
            }
            None => BlockValidationError::other(RiseInvalidTx(error)).into(),
        },
        EVMError::Database(RiseDbError(error)) => map_database_error(error),
        EVMError::HaltedDepositPostRegolith => BlockExecutionError::msg(
            "risevm halted a deposit transaction, which Ethereum has none of",
        ),
    }
}

/// risevm's view of the parent block's state: the evm2 database the block executes on.
struct RiseDb<'a>(Box<dyn DynDatabase + 'a>);

impl Database for RiseDb<'_> {
    type Error = RiseDbError;

    fn basic(&mut self, address: Address) -> Result<Option<AccountInfo>, Self::Error> {
        let info = self.0.get_account(&address).map_err(RiseDbError)?;
        Ok(info.map(|info| AccountInfo {
            balance: info.balance,
            nonce: info.nonce,
            code_hash: info.code_hash,
            code: info.code.as_ref().map(to_rise_code),
            account_id: None,
        }))
    }

    fn code_by_hash(&mut self, code_hash: B256) -> Result<Bytecode, Self::Error> {
        self.0.get_code_by_hash(&code_hash).map(|code| to_rise_code(&code)).map_err(RiseDbError)
    }

    fn storage(&mut self, address: Address, index: U256) -> Result<U256, Self::Error> {
        self.0.get_storage(&address, &index).map_err(RiseDbError)
    }

    fn block_hash(&mut self, number: u64) -> Result<B256, Self::Error> {
        self.0.get_block_hash(&U256::from(number)).map_err(RiseDbError)
    }
}

/// An evm2 database error, carried through risevm unchanged.
#[derive(Debug)]
struct RiseDbError(DatabaseError);

impl fmt::Display for RiseDbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl core::error::Error for RiseDbError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        Some(&self.0)
    }
}

impl DBErrorMarker for RiseDbError {}

/// A transaction risevm rejected.
#[derive(Debug)]
struct RiseInvalidTx(InvalidTransaction);

impl fmt::Display for RiseInvalidTx {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl core::error::Error for RiseInvalidTx {}

impl InvalidTxError for RiseInvalidTx {
    fn is_nonce_too_low(&self) -> bool {
        matches!(self.0, InvalidTransaction::NonceTooLow { .. })
    }

    fn is_gas_limit_too_high(&self) -> bool {
        matches!(
            self.0,
            InvalidTransaction::CallerGasLimitMoreThanBlock |
                InvalidTransaction::TxGasLimitGreaterThanCap { .. }
        )
    }

    fn is_gas_limit_too_low(&self) -> bool {
        matches!(
            self.0,
            InvalidTransaction::CallGasCostMoreThanGasLimit { .. } |
                InvalidTransaction::GasFloorMoreThanGasLimit { .. }
        )
    }

    fn as_any(&self) -> &(dyn Any + 'static) {
        self
    }
}

/// The block's state changes as one update for the engine's state root task, in the same terms
/// evm2 seeds its caches from a bundle with.
fn state_update(bundle: &evm2_state::BundleState) -> StateUpdate {
    let without_code = |info: &Evm2AccountInfo| {
        Evm2AccountInfo::new(info.balance, info.nonce, info.code_hash, None)
    };
    StateUpdate {
        accounts: bundle
            .state
            .iter()
            .map(|(address, account)| AccountUpdate {
                address: *address,
                original: account.original_info.as_ref().map(without_code),
                current: account.info.as_ref().map(without_code),
                created: account.status.is_storage_known() && account.info.is_some(),
                wiped: account.was_destroyed(),
                storage: account.storage.iter().map(|(key, slot)| (*key, *slot)).collect(),
            })
            .collect(),
    }
}

/// Converts risevm's (revm's) bundle into evm2's, which has the same shape.
fn to_evm2_bundle(bundle: rise_state::BundleState) -> evm2_state::BundleState {
    let rise_state::BundleState { state, contracts, mut reverts, state_size, reverts_size } =
        bundle;
    evm2_state::BundleState {
        state: state
            .into_iter()
            .map(|(address, account)| {
                let account = evm2_state::BundleAccount {
                    info: account.info.map(to_evm2_info),
                    original_info: account.original_info.map(to_evm2_info),
                    storage: account
                        .storage
                        .into_iter()
                        .map(|(key, slot)| {
                            (
                                key,
                                evm2_state::StorageSlot {
                                    previous_or_original_value: slot.previous_or_original_value,
                                    present_value: slot.present_value,
                                },
                            )
                        })
                        .collect(),
                    status: to_evm2_status(account.status),
                };
                (address, account)
            })
            .collect(),
        // revm records the empty code of every new plain account; evm2 records only real code.
        contracts: contracts
            .into_iter()
            .filter(|(hash, _)| *hash != KECCAK256_EMPTY)
            .map(|(hash, code)| (hash, to_evm2_code(&code)))
            .collect(),
        reverts: evm2_state::Reverts::new(
            core::mem::take(&mut *reverts)
                .into_iter()
                .map(|block| {
                    block
                        .into_iter()
                        .map(|(address, revert)| (address, to_evm2_revert(revert)))
                        .collect()
                })
                .collect(),
        ),
        state_size,
        reverts_size,
    }
}

fn to_evm2_revert(revert: rise_state::AccountRevert) -> evm2_state::AccountRevert {
    evm2_state::AccountRevert {
        account: match revert.account {
            AccountInfoRevert::DoNothing => evm2_state::AccountInfoRevert::DoNothing,
            AccountInfoRevert::DeleteIt => evm2_state::AccountInfoRevert::DeleteIt,
            AccountInfoRevert::RevertTo(info) => {
                evm2_state::AccountInfoRevert::RevertTo(to_evm2_info(info))
            }
        },
        storage: revert
            .storage
            .into_iter()
            .map(|(key, slot)| {
                let slot = match slot {
                    rise_state::RevertToSlot::Some(value) => evm2_state::RevertToSlot::Some(value),
                    rise_state::RevertToSlot::Destroyed => evm2_state::RevertToSlot::Destroyed,
                };
                (key, slot)
            })
            .collect(),
        previous_status: to_evm2_status(revert.previous_status),
        wipe_storage: revert.wipe_storage,
    }
}

const fn to_evm2_status(status: rise_state::AccountStatus) -> evm2_state::AccountStatus {
    use evm2_state::AccountStatus as Evm2;
    use rise_state::AccountStatus as Rise;
    match status {
        Rise::LoadedNotExisting => Evm2::LoadedNotExisting,
        Rise::Loaded => Evm2::Loaded,
        Rise::LoadedEmptyEIP161 => Evm2::LoadedEmptyEIP161,
        Rise::InMemoryChange => Evm2::InMemoryChange,
        Rise::Changed => Evm2::Changed,
        Rise::Destroyed => Evm2::Destroyed,
        Rise::DestroyedChanged => Evm2::DestroyedChanged,
        Rise::DestroyedAgain => Evm2::DestroyedAgain,
    }
}

fn to_evm2_info(info: AccountInfo) -> Evm2AccountInfo {
    Evm2AccountInfo::new(
        info.balance,
        info.nonce,
        info.code_hash,
        info.code.as_ref().map(to_evm2_code),
    )
}

/// Re-reads raw code as evm2 does: an EIP-7702 delegation if it parses as one, otherwise legacy.
fn to_evm2_code(code: &Bytecode) -> Evm2Bytecode {
    let bytes = code.original_bytes();
    Evm2Bytecode::new_raw_checked(bytes.clone()).unwrap_or_else(|_| Evm2Bytecode::new_legacy(bytes))
}

/// Re-reads raw code as revm does: an EIP-7702 delegation if it parses as one, otherwise legacy.
fn to_rise_code(code: &Evm2Bytecode) -> Bytecode {
    let bytes = code.original_bytes();
    Bytecode::new_raw_checked(bytes.clone()).unwrap_or_else(|_| Bytecode::new_legacy(bytes))
}
