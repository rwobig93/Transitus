//! Schema migrations applied on load when a stored file's `schema_version`
//! is older than the current type's `SCHEMA_VERSION`. Migrations run on the
//! raw parsed [`toml::Value`] (not the typed struct), so a step only needs
//! to describe the shape change from one version to the next.

use std::collections::BTreeMap;
use std::marker::PhantomData;

#[derive(Debug, thiserror::Error)]
pub enum MigrationError {
    /// A stored file's `schema_version` is older than current, but no step
    /// is registered to bridge it - fail closed rather than guess at the
    /// missing shape change.
    #[error("no migration registered from schema version {0}")]
    MissingStep(u32),
    #[error("migration step from schema version {0} failed: {1}")]
    StepFailed(u32, String),
}

type Step = dyn Fn(toml::Value) -> Result<toml::Value, String> + Send + Sync;

/// A registry of `schema_version -> schema_version + 1` migration steps for
/// one stored type `T`.
pub struct Migrator<T> {
    steps: BTreeMap<u32, Box<Step>>,
    _marker: PhantomData<fn() -> T>,
}

impl<T> Migrator<T> {
    pub fn new() -> Self {
        Self {
            steps: BTreeMap::new(),
            _marker: PhantomData,
        }
    }

    /// Registers the step that transforms a file at `from_version` into
    /// `from_version + 1`.
    #[must_use]
    pub fn register(
        mut self,
        from_version: u32,
        step: impl Fn(toml::Value) -> Result<toml::Value, String> + Send + Sync + 'static,
    ) -> Self {
        self.steps.insert(from_version, Box::new(step));
        self
    }

    /// Applies registered steps in sequence until `value` is at
    /// `target_version`. A no-op when `from_version == target_version`.
    pub(crate) fn migrate(
        &self,
        mut value: toml::Value,
        from_version: u32,
        target_version: u32,
    ) -> Result<toml::Value, MigrationError> {
        let mut version = from_version;
        while version < target_version {
            let step = self
                .steps
                .get(&version)
                .ok_or(MigrationError::MissingStep(version))?;
            value = step(value).map_err(|err| MigrationError::StepFailed(version, err))?;
            version += 1;
        }
        Ok(value)
    }
}

impl<T> Default for Migrator<T> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migrate_is_a_no_op_at_the_target_version() {
        let migrator: Migrator<()> = Migrator::new();
        let value = toml::Value::Table(toml::value::Table::new());

        let result = migrator.migrate(value.clone(), 3, 3).expect("no-op");

        assert_eq!(result, value);
    }

    #[test]
    fn migrate_applies_registered_steps_in_sequence() {
        let migrator: Migrator<()> = Migrator::new()
            .register(1, |mut value| {
                if let toml::Value::Table(table) = &mut value {
                    table.insert("migrated_from_v1".into(), toml::Value::Boolean(true));
                }
                Ok(value)
            })
            .register(2, |mut value| {
                if let toml::Value::Table(table) = &mut value {
                    table.insert("migrated_from_v2".into(), toml::Value::Boolean(true));
                }
                Ok(value)
            });
        let value = toml::Value::Table(toml::value::Table::new());

        let result = migrator.migrate(value, 1, 3).expect("both steps apply");

        let table = result.as_table().expect("table");
        assert_eq!(
            table.get("migrated_from_v1"),
            Some(&toml::Value::Boolean(true))
        );
        assert_eq!(
            table.get("migrated_from_v2"),
            Some(&toml::Value::Boolean(true))
        );
    }

    /// Fail-closed: a version gap with no registered step is a hard error,
    /// never a silent pass-through of the un-migrated data.
    #[test]
    fn migrate_fails_closed_on_a_missing_step() {
        let migrator: Migrator<()> = Migrator::new();
        let value = toml::Value::Table(toml::value::Table::new());

        let result = migrator.migrate(value, 1, 2);

        assert!(matches!(result, Err(MigrationError::MissingStep(1))));
    }
}
