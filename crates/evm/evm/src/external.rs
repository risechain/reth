//! Block execution outside the evm2 block executor.

use crate::execute::{
    assemble_built_block, BlockAssembler, BlockBuilderOutcome, BlockExecutionError,
    BlockExecutorFactory, GasOutput,
};
use alloc::{boxed::Box, vec::Vec};
use alloy_consensus::transaction::Recovered;
use alloy_primitives::B256;
use reth_execution_types::{BlockExecutionOutput, StateUpdate};
use reth_primitives_traits::{HeaderTy, NodePrimitives, ReceiptTy, SealedHeader, TxTy};
use reth_storage_api::StateProvider;
use reth_trie_common::updates::TrieUpdates;

/// One block's execution by an executor that is not built from
/// [`BlockExecutorFactory`](crate::BlockExecutorFactory), started by
/// [`ConfigureEvm::external_block_execution`](crate::ConfigureEvm::external_block_execution).
///
/// Starting the execution applies the block's pre-execution changes. Callers then pass the
/// block's transactions in order and [`finish`](Self::finish) it, which applies the post-execution
/// changes. External executions build no block access list, so they only run blocks before
/// Amsterdam.
pub trait ExternalBlockExecution<N: NodePrimitives> {
    /// Executes and commits the block's next transaction, recording its receipt.
    ///
    /// A transaction that fails leaves the execution as it was before the transaction, so a block
    /// builder may skip it and continue. When validating a block, the error makes the block
    /// invalid.
    fn execute_transaction(
        &mut self,
        transaction: Recovered<&N::SignedTx>,
    ) -> Result<GasOutput, BlockExecutionError>;

    /// Returns the receipts of the transactions executed so far, in order.
    fn receipts(&self) -> &[N::Receipt];

    /// Applies the block's post-execution changes and returns its output.
    ///
    /// `state_hook`, if given, receives every state change the block made, as a single update
    /// sent before this returns.
    fn finish(
        self: Box<Self>,
        state_hook: Option<&mut dyn FnMut(StateUpdate)>,
    ) -> Result<BlockExecutionOutput<N::Receipt>, BlockExecutionError>;
}

/// Builds a block on an [`ExternalBlockExecution`], as
/// [`BasicBlockBuilder`](crate::execute::BasicBlockBuilder) does on an evm2
/// [`BlockExecutor`](crate::BlockExecutor).
///
/// The execution applied the block's pre-execution changes when it started, so a builder runs the
/// transactions and finishes.
#[expect(missing_debug_implementations, reason = "the execution is a trait object")]
pub struct ExternalBlockBuilder<'a, F, Assembler, N>
where
    F: BlockExecutorFactory + 'a,
    N: NodePrimitives,
{
    execution: Box<dyn ExternalBlockExecution<N> + 'a>,
    evm_env: F::EvmEnv,
    ctx: F::ExecutionCtx<'a>,
    parent: &'a SealedHeader<HeaderTy<N>>,
    assembler: &'a Assembler,
    transactions: Vec<Recovered<TxTy<N>>>,
    state_hook: Option<Box<dyn FnMut(StateUpdate) + Send>>,
}

impl<'a, F, Assembler, N> ExternalBlockBuilder<'a, F, Assembler, N>
where
    F: BlockExecutorFactory<Transaction = TxTy<N>, Receipt = ReceiptTy<N>> + 'a,
    Assembler: BlockAssembler<F, Block = N::Block>,
    N: NodePrimitives,
{
    /// Creates a builder for the block `evm_env` and `ctx` describe, on an execution
    /// [`ConfigureEvm::external_block_execution`](crate::ConfigureEvm::external_block_execution)
    /// started for them.
    pub fn new(
        execution: Box<dyn ExternalBlockExecution<N> + 'a>,
        evm_env: F::EvmEnv,
        ctx: F::ExecutionCtx<'a>,
        parent: &'a SealedHeader<HeaderTy<N>>,
        assembler: &'a Assembler,
    ) -> Self {
        Self {
            execution,
            evm_env,
            ctx,
            parent,
            assembler,
            transactions: Vec::new(),
            state_hook: None,
        }
    }

    /// Returns the EVM environment of the block being built.
    pub const fn evm_env(&self) -> &F::EvmEnv {
        &self.evm_env
    }

    /// Sets the hook that receives the block's state changes. Unlike an evm2 executor's hook, it
    /// gets them as one update when the block finishes, then is dropped before the state root is
    /// resolved.
    pub fn set_state_hook(&mut self, hook: impl FnMut(StateUpdate) + Send + 'static) {
        self.state_hook = Some(Box::new(hook));
    }

    /// Executes a transaction and saves it for block assembly. A transaction that fails is not
    /// saved and changes nothing, so the caller may continue with the next one.
    pub fn execute_transaction(
        &mut self,
        tx: Recovered<TxTy<N>>,
    ) -> Result<GasOutput, BlockExecutionError> {
        let gas_output = self.execution.execute_transaction(tx.as_recovered_ref())?;
        self.transactions.push(tx);
        Ok(gas_output)
    }

    /// Completes block building, like [`BlockBuilder::finish`](crate::BlockBuilder::finish).
    pub fn finish(
        self,
        state_provider: impl StateProvider,
        state_root_precomputed: Option<(B256, TrieUpdates)>,
    ) -> Result<BlockBuilderOutcome<N>, BlockExecutionError> {
        self.finish_with_state_root(state_provider, move |_| Ok(state_root_precomputed))
    }

    /// Completes block building, resolving an optional state root after execution is finalized,
    /// like [`BlockBuilder::finish_with_state_root`](crate::BlockBuilder::finish_with_state_root).
    pub fn finish_with_state_root(
        self,
        state_provider: impl StateProvider,
        state_root: impl FnOnce(
            &BlockExecutionOutput<ReceiptTy<N>>,
        ) -> Result<Option<(B256, TrieUpdates)>, BlockExecutionError>,
    ) -> Result<BlockBuilderOutcome<N>, BlockExecutionError> {
        let Self { execution, evm_env, ctx, parent, assembler, transactions, mut state_hook } =
            self;

        let output =
            execution.finish(state_hook.as_deref_mut().map(|hook| hook as &mut dyn FnMut(_)))?;
        // A state-root task waits for its hook to drop before it computes the root.
        drop(state_hook);
        assemble_built_block(
            output,
            None,
            evm_env,
            ctx,
            parent,
            assembler,
            transactions,
            state_provider,
            state_root,
        )
    }
}
