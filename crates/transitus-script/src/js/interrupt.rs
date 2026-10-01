//! The run's limits on a QuickJS runtime: the memory limit, a stack limit, and the interrupt
//! handler that ties the engine to the run's [`Budget`] (steps, wall clock and cancellation).

use rquickjs::Runtime;

use crate::host::Budget;

/// QuickJS's own default; it keeps deep recursion an error instead of a crash on any thread.
const STACK_BYTES: usize = 256 * 1024;

pub struct RuntimeLimits<'a>(pub &'a Budget);

impl RuntimeLimits<'_> {
    /// QuickJS calls the handler about every 10 000 bytecode operations (and on calls), so a
    /// step here is that much script work, and a cancel or limit lands within a few
    /// milliseconds. Its interrupt is uncatchable by script `try`/`catch`, and the budget
    /// remembers the first stop, so every later check fails the same way.
    pub fn apply(&self, runtime: &Runtime) {
        runtime.set_memory_limit(self.0.limits().memory_bytes);
        runtime.set_max_stack_size(STACK_BYTES);
        let budget = self.0.clone();
        runtime.set_interrupt_handler(Some(Box::new(move || {
            budget.tick().and_then(|()| budget.check()).is_err()
        })));
    }
}
