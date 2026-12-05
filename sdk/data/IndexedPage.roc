import Model
import Cursor
import PageSize

# Generated Data functions supply the model and declared path. The host owns
# the query shape and resolves visibility from the current operation grant.
IndexedPage(a) :: { source : Model(a), payload : Str }.{
	define : Model(a), Str, Str, I64, Cursor, PageSize -> IndexedPage(a)
	define = |source, path, partition_json, through, after, limit| {
		source,
		payload: Json.to_str({ path, partition_json, through, after: after.to_str(), limit: limit.to_i64() }),
	}

	model : IndexedPage(a) -> Model(a)
	model = |page| page.source

	encode : IndexedPage(a) -> Str
	encode = |page| page.payload
}
