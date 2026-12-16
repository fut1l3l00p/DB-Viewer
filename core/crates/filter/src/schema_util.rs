//! Shared schema lookups used by validation, evaluation and pushdown.

use forensic_db_service::{DatasetSchema, FieldSchema};

use crate::timestamp::TimestampEpoch;

pub(crate) fn field_index(schema: &DatasetSchema, name: &str) -> Option<usize> {
    schema.fields.iter().position(|f| f.name == name)
}

pub(crate) fn field_schema<'a>(
    schema: &'a DatasetSchema,
    name: &str,
) -> Option<&'a FieldSchema> {
    schema.fields.iter().find(|f| f.name == name)
}

pub(crate) fn field_is_pushdown(schema: &DatasetSchema, name: &str) -> bool {
    field_schema(schema, name).is_some_and(|f| f.pushdown)
}

/// Return the timestamp epoch declared on a schema field, if any.
pub(crate) fn field_timestamp_epoch(schema: &DatasetSchema, name: &str) -> Option<TimestampEpoch> {
    let field = field_schema(schema, name)?;
    let semantic = field.semantic.as_ref()?;
    if semantic.kind != "timestamp" {
        return None;
    }
    let epoch = semantic.epoch.as_deref()?;
    TimestampEpoch::from_name(epoch)
}

/// Return true if the schema declares the field's affinity compatible with a
/// literal kind for `in {..}` pushdown.
pub(crate) fn field_affinity_compatible(field: &FieldSchema, literal_kind: LiteralKind) -> bool {
    let affinity = if field.storage_affinity.trim().is_empty() {
        field.declared_type.to_ascii_uppercase()
    } else {
        field.storage_affinity.to_ascii_uppercase()
    };
    match literal_kind {
        LiteralKind::Integer => {
            affinity.contains("INT") || affinity == "NUMERIC" || affinity.is_empty()
        }
        LiteralKind::Real => {
            affinity.contains("REAL")
                || affinity.contains("FLOA")
                || affinity.contains("DOUB")
                || affinity.contains("NUM")
        }
        LiteralKind::Text => {
            affinity.contains("CHAR") || affinity.contains("CLOB") || affinity.contains("TEXT")
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LiteralKind {
    Integer,
    Real,
    Text,
}
