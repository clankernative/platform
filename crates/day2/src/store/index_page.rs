use super::{SELECTION_CURSOR_TTL, SelectionContext, projection, read_row, sql_value};
use crate::{
    authority::RowFilter,
    identity::Id,
    schema::{Kind, PageIndex, Record, Schema},
};
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::aead;
use rusqlite::{Connection, params, params_from_iter, types::Value as SqlValue};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

mod qualification;
pub(crate) use qualification::qualify;

impl Schema {
    pub(crate) fn validate_page_indexes(&self) -> Result<()> {
        let mut paths = std::collections::BTreeSet::new();
        for path in &self.page_indexes {
            day2_contracts::names::identifier(&path.model)?;
            day2_contracts::names::identifier(&path.name)?;
            ensure!(
                path.name != "owned_by" && paths.insert(path.handle()),
                "duplicate or reserved page path"
            );
            let record = self
                .models
                .get(&path.model)
                .context("unknown page path model")?;
            match (&path.partition, &path.order) {
                (None, None) => {}
                (Some(partition), Some(order)) => {
                    ensure!(partition != order, "page partition and order must differ");
                    ensure!(
                        matches!(
                            record.fields.get(partition),
                            Some(
                                Kind::Text
                                    | Kind::Boolean
                                    | Kind::Integer
                                    | Kind::Reference { .. }
                                    | Kind::ModelReference { .. }
                            )
                        ),
                        "unsupported page partition kind"
                    );
                    ensure!(
                        record.fields.get(order) == Some(&Kind::Integer),
                        "page order requires an I64 column"
                    );
                }
                _ => bail!("page path requires both a partition and an order, or an ID page"),
            }
        }
        Ok(())
    }
}

impl PageIndex {
    pub(crate) fn handle(&self) -> String {
        format!("{}_{}_page", self.model, self.name)
    }

    pub(crate) fn scopes<'a>(&self, schema: &'a Schema) -> impl Iterator<Item = Option<&'a str>> {
        std::iter::once(None).chain(
            schema
                .owners
                .get(&self.model)
                .map(|field| Some(field.as_str())),
        )
    }

    pub(crate) fn index_name(&self, owner: Option<&str>) -> String {
        let scope = if owner.is_some() { "owned" } else { "all" };
        format!("day2_page_{scope}_{}", self.handle())
    }

    fn columns<'a>(&'a self, owner: Option<&'a str>) -> impl Iterator<Item = &'a str> {
        owner
            .into_iter()
            .chain(
                self.partition
                    .as_deref()
                    .filter(|field| owner != Some(*field)),
            )
            .chain(self.order.as_deref())
            .chain(std::iter::once("id"))
    }

    pub(crate) fn ddl(&self, owner: Option<&str>) -> String {
        let keys = self
            .columns(owner)
            .map(|field| format!("\"{field}\""))
            .collect::<Vec<_>>()
            .join(",");
        format!(
            "CREATE INDEX \"{}\" ON \"{}\"({keys}) WHERE deleted_at=0",
            self.index_name(owner),
            self.model,
        )
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PageRequest {
    path: String,
    partition_json: String,
    through: i64,
    after: String,
    limit: u16,
}

impl PageRequest {
    pub(crate) fn parse(data: &str) -> Result<Self> {
        ensure!(data.len() <= 100_000, "invalid_index_page");
        let request: Self = serde_json::from_str(data)?;
        ensure!((1..=100).contains(&request.limit), "invalid_page_bounds");
        ensure!(
            request.after.is_empty() || valid_cursor(&request.after),
            crate::error::Failure::InvalidCursor
        );
        Ok(request)
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Boundary {
    id: Id,
    order: i64,
    expires: i64,
}

const KEY_DDL: &str = "CREATE TABLE IF NOT EXISTS day2_index_page_key (
    id INTEGER PRIMARY KEY CHECK(id=1), key BLOB NOT NULL CHECK(length(key)=32)
) STRICT";

pub(crate) fn install_key(connection: &Connection, schema: &Schema) -> Result<()> {
    if !schema.page_indexes.is_empty() {
        connection.execute_batch(KEY_DDL)?;
        let mut key = [0; 32];
        crate::host_inputs::Entropy::fill(&crate::host_inputs::SecureEntropy, &mut key)?;
        connection.execute(
            "INSERT INTO day2_index_page_key VALUES(1,?1) ON CONFLICT(id) DO NOTHING",
            [key.as_slice()],
        )?;
    }
    Ok(())
}

fn cursor_key(connection: &Connection) -> Result<aead::LessSafeKey> {
    let key: Vec<u8> = connection.query_row(
        "SELECT key FROM day2_index_page_key WHERE id=1",
        [],
        |row| row.get(0),
    )?;
    Ok(aead::LessSafeKey::new(
        aead::UnboundKey::new(&aead::AES_256_GCM, &key)
            .map_err(|_| anyhow::anyhow!("invalid_index_page_key"))?,
    ))
}

pub(crate) fn valid_cursor(raw: &str) -> bool {
    raw.strip_prefix("idx1_").is_some_and(|value| {
        (40..=256).contains(&value.len())
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    })
}

fn seal(
    connection: &Connection,
    binding: &[u8],
    boundary: Boundary,
    entropy: &dyn crate::host_inputs::Entropy,
) -> Result<String> {
    let mut nonce = [0; 12];
    entropy.fill(&mut nonce)?;
    let mut payload = serde_json::to_vec(&boundary)?;
    cursor_key(connection)?
        .seal_in_place_append_tag(
            aead::Nonce::assume_unique_for_key(nonce),
            aead::Aad::from(binding),
            &mut payload,
        )
        .map_err(|_| anyhow::anyhow!("index_page_cursor_seal"))?;
    Ok(format!(
        "idx1_{}",
        URL_SAFE_NO_PAD.encode([nonce.as_slice(), &payload].concat())
    ))
}

fn open_cursor(connection: &Connection, binding: &[u8], token: &str, now: i64) -> Result<Boundary> {
    use crate::error::Failure::InvalidCursor;
    let mut sealed = URL_SAFE_NO_PAD
        .decode(&token[5..])
        .map_err(|_| InvalidCursor)?;
    let (nonce, payload) = sealed.split_at_mut(12);
    let nonce = aead::Nonce::try_assume_unique_for_key(nonce).map_err(|_| InvalidCursor)?;
    let plain = cursor_key(connection)?
        .open_in_place(nonce, aead::Aad::from(binding), payload)
        .map_err(|_| InvalidCursor)?;
    let boundary: Boundary = serde_json::from_slice(plain).map_err(|_| InvalidCursor)?;
    ensure!(boundary.expires > now && boundary.id.valid(), InvalidCursor);
    Ok(boundary)
}

// Each template consists of a fixed equality prefix and a single range on
// the next index column. A tied continuation uses a second disjoint seek.
struct Seek<'a> {
    path: &'a PageIndex,
    record: &'a Record,
    owner: Option<&'a str>,
}

impl Seek<'_> {
    fn sql(&self, range: &str) -> String {
        let mut predicates = vec!["deleted_at=0".to_string()];
        if let Some(owner) = self.owner {
            predicates.push(format!("\"{owner}\"=?"));
        }
        if let Some(partition) = &self.path.partition
            && self.owner != Some(partition)
        {
            predicates.push(format!("\"{partition}\"=?"));
        }
        let ordering = self
            .path
            .order
            .as_ref()
            .map_or_else(|| "id".into(), |order| format!("\"{order}\",id"));
        format!(
            "SELECT {} FROM \"{}\" INDEXED BY \"{}\" WHERE {}{range} ORDER BY {ordering} LIMIT ?",
            projection(self.record),
            self.path.model,
            self.path.index_name(self.owner),
            predicates.join(" AND "),
        )
    }

    fn ranges(&self) -> [String; 3] {
        match &self.path.order {
            Some(order) => [
                format!(" AND \"{order}\"<=?"),
                format!(" AND \"{order}\"=? AND id>?"),
                format!(" AND \"{order}\">? AND \"{order}\"<=?"),
            ],
            None => [String::new(), " AND id>?".into(), String::new()],
        }
    }
}

pub(crate) fn validate_storage(connection: &Connection, schema: &Schema) -> Result<()> {
    if !schema.page_indexes.is_empty() {
        cursor_key(connection)?;
    }
    for path in &schema.page_indexes {
        for owner in path.scopes(schema) {
            let name = path.index_name(owner);
            let ddl: String = connection
                .query_row(
                    "SELECT sql FROM sqlite_schema WHERE type='index' AND name=?1 AND tbl_name=?2",
                    params![name, path.model],
                    |row| row.get(0),
                )
                .with_context(|| format!("missing page index {name}"))?;
            ensure!(
                ddl == path.ddl(owner),
                "page index definition differs: {name}"
            );
            let mut statement = connection.prepare(
                "SELECT name, desc, coll FROM pragma_index_xinfo(?1) WHERE key=1 ORDER BY seqno",
            )?;
            let columns = statement
                .query_map([&name], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, bool>(1)?,
                        row.get::<_, String>(2)?,
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            ensure!(
                columns.len() == path.columns(owner).count()
                    && columns.iter().zip(path.columns(owner)).all(
                        |((actual, descending, collation), expected)| {
                            actual == expected && !descending && collation == "BINARY"
                        }
                    ),
                "invalid page index key columns: {name}"
            );
            let seek = Seek {
                path,
                record: &schema.models[&path.model],
                owner,
            };
            for range in seek.ranges() {
                connection.prepare(&seek.sql(&range))?;
            }
        }
    }
    Ok(())
}

pub(super) fn read(
    connection: &Connection,
    schema: &Schema,
    model: &str,
    request: PageRequest,
    visibility: RowFilter,
    scope: &str,
    context: SelectionContext<'_>,
) -> Result<String> {
    let path = schema
        .page_indexes
        .iter()
        .find(|path| path.model == model && path.name == request.path)
        .context("undeclared_page_path")?;
    let record = &schema.models[model];
    let partition_value: Value = serde_json::from_str(&request.partition_json)?;
    let owner = match &visibility {
        RowFilter::All => None,
        RowFilter::Owner { field, actor } => {
            ensure!(
                schema.owners.get(model) == Some(field),
                "page_requires_indexed_owner_scope"
            );
            Some((field.as_str(), actor))
        }
    };
    let mut prefix = Vec::new();
    if let Some((_, actor)) = owner {
        prefix.push(SqlValue::Text(actor.clone()));
    }
    let mut empty_scope = false;
    if let Some(partition) = &path.partition {
        let kind = &record.fields[partition];
        let value = if matches!(kind, Kind::Reference { .. }) {
            let raw = partition_value.as_str().context("invalid_page_partition")?;
            crate::identity::parse_public_or_legacy(raw)?.sql(None)?
        } else {
            ensure!(kind.valid(&partition_value), "invalid_page_partition");
            sql_value(kind, &partition_value)?
        };
        if let Some((_, actor)) = owner.filter(|(field, _)| *field == partition) {
            empty_scope = value != SqlValue::Text(actor.clone());
        } else {
            prefix.push(value);
        }
    } else {
        ensure!(
            partition_value.is_null() && request.through == 0,
            "invalid_id_page_arguments"
        );
    }
    let binding = serde_json::to_vec(&(
        "day2.indexed-page.v1",
        scope,
        schema.hash()?,
        path,
        &partition_value,
        request.through,
        context.operation,
        context.actor,
        owner,
    ))?;
    let seek = Seek {
        path,
        record,
        owner: owner.map(|(field, _)| field),
    };
    let boundary = if request.after.is_empty() {
        None
    } else {
        Some(open_cursor(
            connection,
            &binding,
            &request.after,
            context.now,
        )?)
    };
    if empty_scope {
        return Ok(json!({"items":[],"has_more":false,"next_after":""}).to_string());
    }
    let ranges = seek.ranges();
    let mut rows = Vec::new();
    let mut read_range = |range: &str, extra: &[SqlValue]| -> Result<()> {
        let remaining = usize::from(request.limit) + 1 - rows.len();
        if remaining != 0 {
            let sql = seek.sql(range);
            let mut statement = connection.prepare(&sql)?;
            let limit = SqlValue::Integer(remaining as i64);
            let args = prefix.iter().chain(extra).chain(std::iter::once(&limit));
            rows.extend(
                statement
                    .query_map(params_from_iter(args), |row| read_row(row, record))?
                    .collect::<rusqlite::Result<Vec<_>>>()?,
            );
        }
        Ok(())
    };
    if let Some(boundary) = boundary {
        let id = boundary.id.sql(record.identity.as_ref())?;
        if path.order.is_some() {
            read_range(&ranges[1], &[SqlValue::Integer(boundary.order), id])?;
            read_range(
                &ranges[2],
                &[
                    SqlValue::Integer(boundary.order),
                    SqlValue::Integer(request.through),
                ],
            )?;
        } else {
            read_range(&ranges[1], &[id])?;
        }
    } else if path.order.is_some() {
        read_range(&ranges[0], &[SqlValue::Integer(request.through)])?;
    } else {
        read_range(&ranges[0], &[])?;
    }
    let has_more = rows.len() > usize::from(request.limit);
    rows.truncate(usize::from(request.limit));
    let next = if has_more {
        let row = rows.last().context("missing_page_boundary")?;
        let order = match &path.order {
            Some(order) => serde_json::from_str::<Value>(&row.data)?[order]
                .as_i64()
                .context("invalid_page_order")?,
            None => 0,
        };
        seal(
            connection,
            &binding,
            Boundary {
                id: row.id,
                order,
                expires: context
                    .now
                    .checked_add(SELECTION_CURSOR_TTL)
                    .context("invalid_cursor_clock")?,
            },
            context.entropy,
        )?
    } else {
        String::new()
    };
    Ok(json!({"items":rows,"has_more":has_more,"next_after":next}).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn declared_pages_qualify_and_bind_continuations_to_visibility() -> Result<()> {
        let schema: Schema = serde_json::from_value(json!({
            "models": {"meetings": {"fields": {"state":"text","next_check_at":"integer","owner":"text"}}},
            "inputs": {}, "foreign_keys": [], "owners": {"meetings":"owner"},
            "page_indexes": [
                {"model":"meetings","name":"by_due","partition":"state","order":"next_check_at"},
                {"model":"meetings","name":"by_id","partition":null,"order":null}
            ],
        }))?;
        let mut sqlite = Connection::open_in_memory()?;
        let tx = sqlite.transaction()?;
        for ddl in schema.ddl()? {
            tx.execute_batch(&ddl)?;
        }
        install_key(&tx, &schema)?;
        validate_storage(&tx, &schema)?;
        qualify(&schema)?;
        tx.execute_batch("INSERT INTO meetings(id,version,created_at,deleted_at,state,next_check_at,owner) VALUES
            (1,1,0,0,'waiting',10,'alice'),(2,1,0,0,'waiting',10,'alice'),
            (3,1,0,0,'waiting',11,'alice'),(4,1,0,0,'waiting',20,'alice'),
            (5,1,0,0,'waiting',9,'bob'),(6,1,0,1,'waiting',9,'alice'),
            (7,1,0,0,'done',1,'alice')")?;
        let request =
            |path, partition_json: &str, after: &str, through, visibility| -> Result<Value> {
                let page = read(
                    &tx,
                    &schema,
                    "meetings",
                    PageRequest::parse(
                        &json!({ "path":path, "partition_json":partition_json,
                    "through":through, "after":after, "limit":1 })
                        .to_string(),
                    )?,
                    visibility,
                    "test/meetings",
                    SelectionContext {
                        entropy: &crate::host_inputs::SecureEntropy,
                        invocation: "",
                        actor: "alice",
                        operation: "sweep",
                        now: 100,
                    },
                )?;
                Ok(serde_json::from_str(&page)?)
            };
        let owner = RowFilter::Owner {
            field: "owner".into(),
            actor: "alice".into(),
        };
        let waiting = "\"waiting\"";
        let first = request("by_due", waiting, "", 11, owner.clone())?;
        let cursor = first["next_after"].as_str().context("missing cursor")?;
        assert!(valid_cursor(cursor));
        assert_eq!(first["items"][0]["id"], 1);
        assert!(request("by_due", waiting, cursor, 11, RowFilter::All).is_err());
        assert!(request("by_due", "\"done\"", cursor, 11, owner.clone()).is_err());
        assert!(request("by_due", waiting, cursor, 12, owner.clone()).is_err());
        assert!(request("by_id", "null", cursor, 0, owner.clone()).is_err());
        let next = request("by_due", waiting, cursor, 11, owner.clone())?;
        assert_eq!(next["items"][0]["id"], 2);
        let last = request(
            "by_due",
            waiting,
            next["next_after"].as_str().unwrap(),
            11,
            owner,
        )?;
        assert_eq!(last["items"][0]["id"], 3);
        assert_eq!(last["has_more"], false);
        tx.execute_batch("DROP INDEX day2_page_owned_meetings_by_due_page;
            CREATE INDEX day2_page_owned_meetings_by_due_page ON meetings(next_check_at,state,id) WHERE deleted_at=0")?;
        assert!(
            validate_storage(&tx, &schema)
                .unwrap_err()
                .to_string()
                .contains("page index definition differs")
        );
        Ok(())
    }
}
