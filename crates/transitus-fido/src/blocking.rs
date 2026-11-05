//! Panic-isolated blocking execution of HID work.

use crate::FidoError;

/// Runs `work` on tokio's blocking pool. HID calls may block until the user touches the key,
/// and the libraries underneath can panic (hidapi initialisation is `expect`ed); a panic or a
/// cancelled worker surfaces as [`FidoError::Backend`] instead of unwinding into the caller.
pub async fn run_blocking<T, E>(
    work: impl FnOnce() -> Result<T, E> + Send + 'static,
) -> Result<T, E>
where
    T: Send + 'static,
    E: From<FidoError> + Send + 'static,
{
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|_| E::from(FidoError::Backend("the HID worker failed".into())))?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn returns_the_result_of_the_work() {
        let value = run_blocking(|| Ok::<_, FidoError>(7)).await;
        assert_eq!(value, Ok(7));
    }

    #[tokio::test]
    async fn a_panic_in_the_work_becomes_a_backend_error() {
        let result: Result<(), FidoError> = run_blocking(|| panic!("hid exploded")).await;
        assert_eq!(
            result,
            Err(FidoError::Backend("the HID worker failed".into()))
        );
    }
}
