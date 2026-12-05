//! Exercise the actual generated seek statements against the pinned SQLite.
use super::Seek;
use crate::schema::{Kind, PageIndex, Record, Schema};
use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, StatementStatus, params_from_iter, types::Value as SqlValue};

pub(crate) fn qualify(schema: &Schema) -> Result<()> {
    for path in &schema.page_indexes {
        for owner in path.scopes(schema) {
            qualify_scope(path, &schema.models[&path.model], owner)
                .with_context(|| format!("qualify page access path {}", path.handle()))?;
        }
    }
    Ok(())
}

fn qualify_scope(path: &PageIndex, record: &Record, owner: Option<&str>) -> Result<()> {
    let connection = Connection::open_in_memory()?;
    let seek = Seek {
        path,
        record,
        owner,
    };
    let id_type = if record.identity.is_some() {
        "BLOB NOT NULL"
    } else {
        "INTEGER"
    };
    let fields = record
        .fields
        .iter()
        .map(|(field, kind)| {
            let indexed = path.partition.as_ref() == Some(field)
                || path.order.as_ref() == Some(field)
                || owner == Some(field);
            let storage = if indexed { kind.ddl()? } else { "ANY" };
            Ok(format!(",\"{field}\" {storage}"))
        })
        .collect::<Result<String>>()?;
    connection.execute_batch(&format!(
        "CREATE TABLE \"{}\"(id {id_type} PRIMARY KEY,version INTEGER NOT NULL DEFAULT 1,
         created_at INTEGER NOT NULL DEFAULT 0,deleted_at INTEGER NOT NULL{fields}) STRICT",
        path.model,
    ))?;
    connection.execute_batch(&path.ddl(owner))?;

    let sample = |field: &str, variant: i64| -> SqlValue {
        match record.fields[field] {
            Kind::Text => SqlValue::Text(format!("sample{variant}")),
            Kind::ModelReference { .. } => SqlValue::Blob(vec![variant as u8; 16]),
            _ => SqlValue::Integer(variant),
        }
    };
    let id = |value: i64| {
        if record.identity.is_some() {
            SqlValue::Blob((value as i128).to_be_bytes().to_vec())
        } else {
            SqlValue::Integer(value)
        }
    };
    let partition = path
        .partition
        .as_deref()
        .filter(|field| owner != Some(*field));
    let key_fields = owner.into_iter().chain(partition).collect::<Vec<_>>();
    let columns = key_fields
        .iter()
        .copied()
        .chain(path.order.as_deref())
        .map(|field| format!(",\"{field}\""))
        .collect::<String>();
    let placeholders = ",?".repeat(key_fields.len() + usize::from(path.order.is_some()));
    let sql = format!(
        "INSERT INTO \"{}\"(id,deleted_at{columns}) VALUES(?,?{placeholders})",
        path.model
    );
    let mut insert = connection.prepare(&sql)?;
    let mut insert_row = |id_value, rank, deleted, skip: Option<&str>| -> Result<()> {
        let args = [id(id_value), SqlValue::Integer(deleted)]
            .into_iter()
            .chain(
                key_fields
                    .iter()
                    .map(|field| sample(field, i64::from(skip == Some(*field)))),
            )
            .chain(path.order.as_ref().map(|_| SqlValue::Integer(rank)));
        insert.execute(params_from_iter(args))?;
        Ok(())
    };
    for (number, order) in [
        (10, 0),
        (11, 0),
        (12, 0),
        (20_000, 1),
        (20_001, 1),
        (20_002, 2),
    ] {
        insert_row(number, order, 0, None)?;
    }
    let mut seed = |first, count| -> Result<()> {
        for i in first..first + count {
            insert_row(100 + i, 0, 1, None)?;
            for (n, field) in key_fields.iter().enumerate() {
                insert_row(50_000 + n as i64 * 10_000 + i, 0, 0, Some(field))?;
            }
            if path.order.is_some() {
                insert_row(10_000 + i, 1, 0, None)?;
            }
        }
        Ok(())
    };
    let args = key_fields
        .iter()
        .map(|field| sample(field, 0))
        .collect::<Vec<_>>();
    let ranges = seek.ranges();
    let run = |range: &str, extra: &[SqlValue]| -> Result<(Vec<SqlValue>, i32)> {
        let mut statement = connection.prepare(&seek.sql(range))?;
        let params = args
            .iter()
            .chain(extra)
            .chain(std::iter::once(&SqlValue::Integer(3)));
        let rows = statement
            .query_map(params_from_iter(params), |row| row.get(0))?
            .collect::<rusqlite::Result<Vec<SqlValue>>>()?;
        ensure!(
            statement.get_status(StatementStatus::Sort) == 0,
            "page seek requires a sort"
        );
        Ok((rows, statement.get_status(StatementStatus::VmStep)))
    };
    let pages = || -> Result<Vec<(Vec<SqlValue>, i32)>> {
        let first = if path.order.is_some() {
            run(&ranges[0], &[SqlValue::Integer(2)])?
        } else {
            run(&ranges[0], &[])?
        };
        ensure!(
            first.0 == [id(10), id(11), id(12)],
            "unexpected first page order"
        );
        if path.order.is_some() {
            let ties = run(&ranges[1], &[SqlValue::Integer(1), id(20_000)])?;
            let tail = run(&ranges[2], &[SqlValue::Integer(1), SqlValue::Integer(2)])?;
            ensure!(
                ties.0 == [id(20_001)] && tail.0 == [id(20_002)],
                "incorrect tied continuation"
            );
            Ok(vec![first, ties, tail])
        } else {
            let tail = run(&ranges[1], &[id(20_000)])?;
            ensure!(
                tail.0 == [id(20_001), id(20_002)],
                "incorrect ID continuation"
            );
            Ok(vec![first, tail])
        }
    };
    // Sample each adjacent range before growth so an end-of-range check
    // costs the same in both fixtures.
    seed(0, 1)?;
    let baseline = pages()?;
    seed(1, 4096)?;
    ensure!(
        pages()? == baseline,
        "indexed seek work grew with unrelated rows"
    );
    Ok(())
}
