//! Differential tests: Osaka blocks executed by risevm (through
//! [`ConfigureEvm::external_block_execution`]) must produce exactly evm2's output.

use alloy_consensus::{
    constants::ETH_TO_WEI, transaction::Recovered, Header, TxEip1559, TxEip4844, TxLegacy,
};
use alloy_eips::{
    eip2935::{HISTORY_STORAGE_ADDRESS, HISTORY_STORAGE_CODE},
    eip4788::{BEACON_ROOTS_ADDRESS, BEACON_ROOTS_CODE},
    eip4895::{Withdrawal, Withdrawals},
    eip7002::{WITHDRAWAL_REQUEST_PREDEPLOY_ADDRESS, WITHDRAWAL_REQUEST_PREDEPLOY_CODE},
    eip7251::{CONSOLIDATION_REQUEST_PREDEPLOY_ADDRESS, CONSOLIDATION_REQUEST_PREDEPLOY_CODE},
};
use alloy_primitives::{address, b256, keccak256, Address, Bytes, TxKind, B256, U256};
use evm2::{
    bytecode::Bytecode,
    evm::{AccountInfo, InMemoryDB},
};
use reth_chainspec::{ChainSpec, ChainSpecBuilder, MAINNET};
use reth_ethereum_primitives::{Block, BlockBody, Receipt, Transaction, TransactionSigned};
use reth_evm::{
    execute::{BlockExecutionOutput, Executor},
    BlockBuilder, BlockExecutionError, BlockExecutor, BlockValidationError, ConfigureEvm, Db,
    ExternalBlockBuilderFor, NextBlockEnvAttributes,
};
use reth_evm_ethereum::EthEvmConfig;
use reth_execution_types::BundleSource;
use reth_primitives_traits::{Block as _, RecoveredBlock, SealedHeader};
use reth_storage_api::noop::NoopProvider;
use reth_testing_utils::generators::{self, sign_tx_with_key_pair};
use reth_trie_common::updates::TrieUpdates;
use secp256k1::Keypair;
use std::sync::Arc;

/// Stores `BLOBBASEFEE` at slot 1, `BLOBHASH(0)` at slot 2 and `CALLER` at slot 3.
const ENV_READER: Address = address!("0x00000000000000000000000000000000000e0001");
const ENV_READER_CODE: [u8; 15] =
    [0x4a, 0x60, 0x01, 0x55, 0x60, 0x00, 0x49, 0x60, 0x02, 0x55, 0x33, 0x60, 0x03, 0x55, 0x00];
/// An account that exists but is empty, which a zero-amount withdrawal touches and so deletes.
const EMPTY_ACCOUNT: Address = address!("0x00000000000000000000000000000000000e0002");
const RECIPIENT: Address = address!("0x00000000000000000000000000000000000e0003");
const VALIDATOR: Address = address!("0x00000000000000000000000000000000000e0004");
/// A blob versioned hash: any 32 bytes whose first byte is the KZG version, `0x01`.
const KZG_VERSIONED_HASH: B256 =
    b256!("0x0122222222222222222222222222222222222222222222222222222222222222");
const BENEFICIARY: Address = address!("0x00000000000000000000000000000000000c0b0e");
const BASE_FEE: u64 = 7;
const GAS_LIMIT: u64 = 30_000_000;
const PARENT_BEACON_BLOCK_ROOT: B256 = B256::with_last_byte(0xbb);
const PREV_RANDAO: B256 = B256::with_last_byte(0xcc);

fn osaka_chain_spec() -> Arc<ChainSpec> {
    Arc::new(
        ChainSpecBuilder::from(&*MAINNET)
            .shanghai_activated()
            .cancun_activated()
            .prague_activated()
            .osaka_activated()
            .build(),
    )
}

fn contract(code: Bytes) -> AccountInfo {
    AccountInfo {
        nonce: 1,
        balance: U256::ZERO,
        code_hash: keccak256(&code),
        code: Some(Bytecode::new_raw(code)),
        ..AccountInfo::empty()
    }
}

/// The parent state: the system contracts, a funded sender, the env reader and an empty account.
fn pre_state(sender: Address) -> InMemoryDB {
    let mut db = InMemoryDB::default();
    for (address, code) in [
        (BEACON_ROOTS_ADDRESS, BEACON_ROOTS_CODE.clone()),
        (HISTORY_STORAGE_ADDRESS, HISTORY_STORAGE_CODE.clone()),
        (WITHDRAWAL_REQUEST_PREDEPLOY_ADDRESS, WITHDRAWAL_REQUEST_PREDEPLOY_CODE.clone()),
        (CONSOLIDATION_REQUEST_PREDEPLOY_ADDRESS, CONSOLIDATION_REQUEST_PREDEPLOY_CODE.clone()),
        (ENV_READER, Bytes::from_static(&ENV_READER_CODE)),
    ] {
        db.insert_account_info(&address, contract(code));
    }
    db.insert_account_info(
        &sender,
        AccountInfo { nonce: 0, balance: U256::from(100 * ETH_TO_WEI), ..Default::default() },
    );
    db.insert_account_info(&EMPTY_ACCOUNT, AccountInfo::default());
    db
}

fn sender() -> (Keypair, Address) {
    let key_pair = generators::generate_key(&mut generators::rng());
    let address =
        Address::from_raw_public_key(&key_pair.public_key().serialize_uncompressed()[1..]);
    (key_pair, address)
}

/// Transactions exercising transfers, creation, storage, logs, blobs and a withdrawal request,
/// with nonces 0 to 3 and fees that cover a base fee of [`BASE_FEE`].
fn osaka_transactions(chain_spec: &ChainSpec, key_pair: Keypair) -> Vec<TransactionSigned> {
    let chain_id = chain_spec.chain.id();
    let sign = |tx| -> TransactionSigned { sign_tx_with_key_pair(key_pair, tx) };

    // Init code: SSTORE(0, 42), LOG0 over 32 bytes of memory, then deploy the one-byte `STOP`.
    let init_code = Bytes::from_static(&[
        0x60, 0x2a, 0x60, 0x00, 0x55, 0x60, 0x20, 0x60, 0x00, 0xa0, 0x60, 0x00, 0x60, 0x00, 0x53,
        0x60, 0x01, 0x60, 0x00, 0xf3,
    ]);
    vec![
        sign(Transaction::Eip1559(TxEip1559 {
            chain_id,
            nonce: 0,
            gas_limit: 21_000,
            max_fee_per_gas: 20,
            max_priority_fee_per_gas: 3,
            to: TxKind::Call(RECIPIENT),
            value: U256::from(ETH_TO_WEI),
            ..Default::default()
        })),
        sign(Transaction::Legacy(TxLegacy {
            chain_id: Some(chain_id),
            nonce: 1,
            gas_price: 10,
            gas_limit: 200_000,
            to: TxKind::Create,
            input: init_code,
            ..Default::default()
        })),
        sign(Transaction::Eip4844(TxEip4844 {
            chain_id,
            nonce: 2,
            gas_limit: 100_000,
            max_fee_per_gas: 20,
            max_priority_fee_per_gas: 1,
            to: ENV_READER,
            max_fee_per_blob_gas: 10,
            blob_versioned_hashes: vec![KZG_VERSIONED_HASH],
            ..Default::default()
        })),
        sign(Transaction::Legacy(TxLegacy {
            chain_id: Some(chain_id),
            nonce: 3,
            gas_price: 10,
            gas_limit: 200_000,
            to: TxKind::Call(WITHDRAWAL_REQUEST_PREDEPLOY_ADDRESS),
            // `MIN_WITHDRAWAL_REQUEST_FEE` is 1 wei; overpaying is allowed.
            value: U256::from(2),
            // 48-byte validator public key and an 8-byte amount.
            input: [[0x11; 48].as_slice(), &[0, 0, 0, 0, 0, 0, 0, 9]].concat().into(),
        })),
    ]
}

/// Withdrawals summing per address, and a zero amount to [`EMPTY_ACCOUNT`].
fn osaka_withdrawals() -> Withdrawals {
    Withdrawals::new(vec![
        Withdrawal { index: 0, validator_index: 1, address: VALIDATOR, amount: 5 },
        Withdrawal { index: 1, validator_index: 2, address: VALIDATOR, amount: 7 },
        Withdrawal { index: 2, validator_index: 3, address: EMPTY_ACCOUNT, amount: 0 },
        Withdrawal { index: 3, validator_index: 4, address: RECIPIENT, amount: 1 },
    ])
}

/// An Osaka block with [`osaka_transactions`] and [`osaka_withdrawals`].
fn osaka_block(chain_spec: &ChainSpec, key_pair: Keypair) -> RecoveredBlock<Block> {
    let header = Header {
        number: 1,
        timestamp: 12,
        parent_hash: B256::with_last_byte(0xaa),
        parent_beacon_block_root: Some(PARENT_BEACON_BLOCK_ROOT),
        beneficiary: BENEFICIARY,
        gas_limit: GAS_LIMIT,
        base_fee_per_gas: Some(BASE_FEE),
        excess_blob_gas: Some(0),
        blob_gas_used: Some(131_072),
        mix_hash: PREV_RANDAO,
        ..chain_spec.genesis_header().clone()
    };
    Block {
        header,
        body: BlockBody {
            transactions: osaka_transactions(chain_spec, key_pair),
            ommers: vec![],
            withdrawals: Some(osaka_withdrawals()),
        },
    }
    .try_into_recovered()
    .unwrap()
}

/// Executes `block` with evm2's block executor, which [`ConfigureEvm::executor_for_block`] builds
/// without consulting the external executor.
fn execute_with_evm2(
    evm_config: &EthEvmConfig,
    db: InMemoryDB,
    block: &RecoveredBlock<Block>,
) -> BlockExecutionOutput<Receipt> {
    let mut executor = evm_config.executor_for_block(db, block.sealed_block()).unwrap();
    executor.apply_pre_execution_changes().unwrap();
    for tx in block.transactions_recovered() {
        executor.execute_transaction(tx).unwrap();
    }
    executor.finish().unwrap()
}

#[test]
fn osaka_block_matches_evm2() {
    let chain_spec = osaka_chain_spec();
    let evm_config = EthEvmConfig::new(chain_spec.clone());
    let (key_pair, sender) = sender();
    let block = osaka_block(&chain_spec, key_pair);

    let expected = execute_with_evm2(&evm_config, pre_state(sender), &block);
    let output = evm_config.executor(pre_state(sender)).execute(&block).unwrap();

    // Every transaction succeeded and the block is non-trivial, so the comparison means something.
    assert!(expected.result.receipts.iter().all(|receipt| receipt.success));
    assert_eq!(expected.result.blob_gas_used, 131_072);
    assert!(!expected.result.requests.is_empty());

    assert_eq!(output.result.receipts, expected.result.receipts);
    assert_eq!(output.result.requests, expected.result.requests);
    assert_eq!(output.result.gas_used, expected.result.gas_used);
    assert_eq!(output.result.blob_gas_used, expected.result.blob_gas_used);
    assert_eq!(output.state.state, expected.state.state);
    assert_eq!(output.state.contracts.len(), 1, "only the created contract's code");
    assert_eq!(
        output.state.contracts.keys().collect::<Vec<_>>(),
        expected.state.contracts.keys().collect::<Vec<_>>()
    );
    assert_eq!(output.state.reverts, expected.state.reverts);
}

/// A transaction that fails validation makes the block invalid on both EVMs.
#[test]
fn invalid_transaction_is_rejected_like_evm2() {
    let chain_spec = osaka_chain_spec();
    let evm_config = EthEvmConfig::new(chain_spec.clone());
    let (key_pair, sender) = sender();
    let mut block = osaka_block(&chain_spec, key_pair).into_block();
    // Over EIP-7825's transaction gas limit cap.
    block.body.transactions = vec![sign_tx_with_key_pair(
        key_pair,
        Transaction::Legacy(TxLegacy {
            chain_id: Some(chain_spec.chain.id()),
            nonce: 0,
            gas_price: 10,
            gas_limit: (1 << 24) + 1,
            to: TxKind::Call(RECIPIENT),
            ..Default::default()
        }),
    )];
    let block = block.try_into_recovered().unwrap();

    let mut evm2 = evm_config.executor_for_block(pre_state(sender), block.sealed_block()).unwrap();
    evm2.apply_pre_execution_changes().unwrap();
    let evm2_error = evm2.execute_transaction(block.transactions_recovered().next().unwrap());
    assert!(evm2_error.is_err());

    let error = evm_config.executor(pre_state(sender)).execute(&block).unwrap_err();
    assert!(error.as_validation().is_some(), "{error}");
}

/// A batch executes each block on top of the previous one's state, as the pipeline does: the
/// second block matches evm2 executing it on top of evm2's first-block state, and the batch keeps
/// one set of reverts per block.
#[test]
fn batch_carries_state_between_blocks_like_evm2() {
    let chain_spec = osaka_chain_spec();
    let evm_config = EthEvmConfig::new(chain_spec.clone());
    let (key_pair, sender) = sender();
    let first = osaka_block(&chain_spec, key_pair);

    // The sender's nonce continues from the first block, so the second fails without its state.
    let mut second = first.clone_block();
    second.header.number = 2;
    second.header.timestamp = 24;
    second.header.parent_hash = first.hash();
    second.header.blob_gas_used = Some(0);
    second.body.withdrawals = Some(Withdrawals::default());
    second.body.transactions = vec![sign_tx_with_key_pair(
        key_pair,
        Transaction::Eip1559(TxEip1559 {
            chain_id: chain_spec.chain.id(),
            nonce: 4,
            gas_limit: 21_000,
            max_fee_per_gas: 20,
            max_priority_fee_per_gas: 3,
            to: TxKind::Call(RECIPIENT),
            value: U256::from(1),
            ..Default::default()
        }),
    )];
    let second = second.try_into_recovered().unwrap();

    let mut db = pre_state(sender);
    let first_output = execute_with_evm2(&evm_config, db.clone(), &first);
    db.commit_source(&BundleSource(&first_output.state));
    let expected = execute_with_evm2(&evm_config, db, &second);

    let mut executor = evm_config.batch_executor(pre_state(sender));
    executor.execute_one(&first).unwrap();
    let result = executor.execute_one(&second).unwrap();
    let state = executor.into_state();

    assert_eq!(result.receipts, expected.result.receipts);
    assert_eq!(result.requests, expected.result.requests);
    assert_eq!(result.gas_used, expected.result.gas_used);
    assert_eq!(state.reverts.len(), 2);
}

/// Building a block on risevm gives exactly the block evm2 builds from the same parent, attributes
/// and transactions, and a transaction risevm rejects is skipped without changing the block.
#[test]
fn built_block_matches_evm2() {
    let chain_spec = osaka_chain_spec();
    let evm_config = EthEvmConfig::new(chain_spec.clone());
    let (key_pair, sender) = sender();
    // At the gas target the base fee stays at the parent's.
    let parent = SealedHeader::seal_slow(Header {
        gas_limit: GAS_LIMIT,
        gas_used: GAS_LIMIT / 2,
        base_fee_per_gas: Some(BASE_FEE),
        excess_blob_gas: Some(0),
        blob_gas_used: Some(0),
        parent_beacon_block_root: Some(B256::with_last_byte(0xaa)),
        ..chain_spec.genesis_header().clone()
    });
    let attributes = NextBlockEnvAttributes {
        timestamp: 12,
        suggested_fee_recipient: BENEFICIARY,
        prev_randao: PREV_RANDAO,
        gas_limit: GAS_LIMIT,
        parent_beacon_block_root: Some(PARENT_BEACON_BLOCK_ROOT),
        withdrawals: Some(osaka_withdrawals()),
        extra_data: Bytes::new(),
        slot_number: None,
    };
    let transactions = osaka_transactions(&chain_spec, key_pair)
        .into_iter()
        .map(|tx| Recovered::new_unchecked(tx, sender))
        .collect::<Vec<_>>();
    // `NoopProvider` computes no state root; both builders take the same one.
    let state_root = || Some((B256::with_last_byte(0xdd), TrieUpdates::default()));

    let mut evm2 =
        evm_config.builder_for_next_block(pre_state(sender), &parent, attributes.clone()).unwrap();
    evm2.apply_pre_execution_changes().unwrap();
    for tx in &transactions {
        evm2.execute_transaction(tx.clone()).unwrap();
    }
    let expected = evm2.finish(NoopProvider::default(), state_root()).unwrap();

    let evm_env = evm_config.next_evm_env(&parent, &attributes).unwrap();
    let ctx = evm_config.context_for_next_block(&parent, attributes).unwrap();
    let execution = evm_config
        .external_block_execution(Box::new(Db::new(pre_state(sender))), &evm_env, &ctx)
        .expect("risevm takes Osaka blocks")
        .unwrap();
    let mut builder = ExternalBlockBuilderFor::<EthEvmConfig>::new(
        execution,
        evm_env,
        ctx,
        &parent,
        evm_config.block_assembler(),
    );
    let mut gas_used = 0;
    for (index, tx) in transactions.iter().enumerate() {
        gas_used += builder.execute_transaction(tx.clone()).unwrap().tx_gas_used();
        if index == 0 {
            // A replay of the first transaction: its nonce is now too low.
            let error = builder.execute_transaction(tx.clone()).unwrap_err();
            assert!(
                matches!(
                    &error,
                    BlockExecutionError::Validation(BlockValidationError::InvalidTx { error, .. })
                        if error.is_nonce_too_low()
                ),
                "{error}"
            );
        }
    }
    let outcome = builder.finish(NoopProvider::default(), state_root()).unwrap();

    assert_eq!(gas_used, expected.execution_result.gas_used);
    assert_eq!(outcome.block.body().transactions.len(), transactions.len());
    assert_eq!(outcome.block.hash(), expected.block.hash());
    assert_eq!(outcome.execution_result, expected.execution_result);
    assert_eq!(outcome.execution_state.state, expected.execution_state.state);
    assert_eq!(outcome.execution_state.reverts, expected.execution_state.reverts);
}
