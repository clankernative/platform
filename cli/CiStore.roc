import Cli
import Problem
import "fixtures/ci-store-report.json" as golden_report : Str

## `day2 ci store`: the request the CLI hands the platform host and the report the host returns.
CiStore :: [].{

	## One stored object, created only while absent.
	Object : { name : Str, bytes : U64, digest : Str, generation : Str }

	## The host's report (crates/day2-ops/src/ci_store.rs `Report`). The host owns the shape;
	## cli/fixtures/ci-store-report.json pins it for both sides. A push run on main stores its artifact and receipt in the
	## main lane. A pull request run stores below `pr/`: its `run.json` marker first, then, when it built, its artifact and
	## receipt; one that built nothing stores its marker alone and says why. A run that stored nothing at all says why
	## and names no bucket, prefix or object.
	Outcome : {
		format : U64,
		repository : Str,
		event : Str,
		run : U64,
		attempt : U64,
		stored : Bool,
		reason : Try(Str, [Null]),
		bucket : Try(Str, [Null]),
		prefix : Try(Str, [Null]),
		objects : List(Object),
	}

	## A decoded report and the host's exact text, which `--agent` output carries verbatim.
	Report : { outcome : Outcome, text : Str }

	## The request the recipe hands the host, which validates it again: the run's directory and the instance's cases.
	request : Cli.CiKeyed -> Str
	request = |store| {
		parts = store.parts()
		Json.to_str({ directory: parts.directory.to_str(), cases: parts.cases })
	}

	## A report is accepted only in format 1, in the run's lane, with exactly the objects that lane writes in the order
	## it writes them, all below the prefix, and a reason exactly when no artifact was stored.
	report : Str -> Try(Report, [InvalidReport])
	report = |text| {
		parsed : Try(Outcome, _)
		parsed = Json.parse(text)
		decoded = parsed.map_err(|_| InvalidReport)?
		stored = decoded.stored
		pulled = decoded.event == "pull_request"
		written = !decoded.objects.is_empty()
		explained = decoded.reason.is_ok() != stored
		placed = decoded.bucket.is_ok() == written and decoded.prefix.is_ok() == written
		# A push run always stores; a pull request run claims its name with its marker first.
		pushed = pulled or stored
		expected =
			if pulled {
				if stored ["run.json", "artifact.tar.gz", "receipt.json"] else if written ["run.json"] else []
			} else {
				["artifact.tar.gz", "receipt.json"]
			}
		files = decoded.objects.map(
			|object| match object.name.split_on("/").last() {
				Ok(file) => file
				Err(_) => ""
			},
		)
		counted = files == expected
		# A push run on main stores in the main lane, a pull request run below pr/, and every object is below the prefix.
		laned = match decoded.prefix {
			Ok(prefix) => {
				(decoded.event == "push" or decoded.event == "workflow_dispatch" or pulled)
					and prefix.starts_with("pr/") == pulled
						and decoded.objects.all(|object| object.name.starts_with("${prefix}/"))
			}
			Err(_) => Bool.True
		}
		if decoded.format == 1 and explained and placed and pushed and counted and laned {
			Ok({ outcome: decoded, text })
		} else {
			Err(InvalidReport)
		}
	}

	## A failed store exits 6 with the host's message, and so fails the required job.
	problem : Str -> Problem
	problem = |error| Problem.CiStoreFailed(error)
}

store : List(Str) -> Try(Cli.CiKeyed, Problem)
store = |args| match Cli.parse(["ci", "store"].concat(args)) {
	Ok(Cli.Request.CiStore(value)) => Ok(value)
	Ok(_) => Err(Problem.UnknownCommand)
	Err(problem) => Err(problem)
}

# The request names the run's directory and the instance's case count; the inputs come from the CI environment.
expect match store(["/work/ci", "6"]) {
	Ok(value) => CiStore.request(value) == "{\"cases\":6,\"directory\":\"/work/ci\"}"
	Err(_) => Bool.False
}
expect match Cli.parse(["ci", "store", "/work/ci"]) {
	Err(problem) => problem.exit_code() == 2
	Ok(_) => Bool.False
}
expect store(["/work/ci", "3"]).is_err()
expect store(["/work/ci", "six"]).is_err()
expect store(["/work/ci", "6", "--demo"]).is_err()
expect Cli.requested(["ci", "store", "/work/ci", "6"]).name() == "ci.store"
expect match store(["/work/ci", "6"]) {
	Ok(value) => Cli.arguments(Cli.Request.CiStore(value)) == ["day2", "ci", "store", "/work/ci", "6"]
	Err(_) => Bool.False
}

# The host's golden report, a push run's, decodes and keeps its exact text.
expect match CiStore.report(golden_report) {
	Ok(decoded) => decoded.text
		== golden_report
		and decoded.outcome.stored
			and decoded.outcome.objects.map(|object| object.name.ends_with("/receipt.json"))
				== [Bool.False, Bool.True]
	Err(_) => Bool.False
}

# A stored report without its objects, or one that also gives a reason, is refused.
expect CiStore.report(golden_report.replace_first("\"format\": 1", "\"format\": 2")).is_err()
expect CiStore.report(golden_report.replace_first("\"reason\": null", "\"reason\": \"routed\"")).is_err()
expect CiStore.report(golden_report.replace_first("\"stored\": true", "\"stored\": false")).is_err()
# A push run stores only in the main lane, and a pull request run only below pr/ and with its marker first.
expect CiStore.report(golden_report.replace_first("\"event\": \"push\"", "\"event\": \"pull_request\"")).is_err()
expect CiStore.report(golden_report.replace_each("\"5d5d", "\"pr/5d5d")).is_err()
expect CiStore.report(golden_report.replace_first("/41/2/receipt.json", "/41/1/receipt.json")).is_err()

prefix =
	"pr/5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d/abababababababababababababababababababababababababababababababab-6/41/2"

object =
	|
		file,
	|
		"{\"name\": \"${prefix}/${file}\", \"bytes\": 25, \"digest\": \"sha256:${
			Str.repeat(
				"e2",
				32,
			)
		}\", \"generation\": \"1\"}"

pulled = |stored, reason, objects|
	"{\"format\": 1, \"repository\": \"tools/links\", \"event\": \"pull_request\", \"run\": 41, \"attempt\": 2, \"stored\": ${stored}, \"reason\": ${reason}, \"bucket\": \"exampleco-tools-links-ci\", \"prefix\": \"${prefix}\", \"objects\": [${
		Str.join_with(
			objects.map(object),
			", ",
		)
	}]}"

# A pull request run that built stores its marker, then its artifact and receipt; one that built nothing, its marker
# alone, and says why.
expect CiStore.report(pulled("true", "null", ["run.json", "artifact.tar.gz", "receipt.json"])).is_ok()
expect CiStore.report(pulled("false", "\"built nothing\"", ["run.json"])).is_ok()
# A marker after the artifact, a stored artifact without its marker, or a marker-only run that claims to have stored,
# is refused.
expect CiStore.report(pulled("true", "null", ["artifact.tar.gz", "run.json", "receipt.json"])).is_err()
expect CiStore.report(pulled("true", "null", ["artifact.tar.gz", "receipt.json"])).is_err()
expect CiStore.report(pulled("true", "null", ["run.json"])).is_err()
expect CiStore.report(pulled("false", "\"built nothing\"", [])).is_err()
expect CiStore.problem("git-oidc refused the token request with HTTP 403").exit_code() == 6
