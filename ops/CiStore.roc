import Capability

## `day2 ci store`: the last step of an app's org-scoped CI run. The CLI hands over a request naming the run's directory
## and the instance's case count; the host reads the run's record, the store inputs and ci check's output, and refuses
## any step out of order. This recipe owns the order: git-oidc's token, then Google STS's federated access token, then a
## pull request run's marker, which claims its name whether or not it built, then the artifact, then its receipt last,
## the marker that the artifact beside it is complete. The host stores a push run on main in the main lane and a pull
## request run below `pr/`; a pull request run whose change built nothing stores only its marker, and one whose head
## tree has no app/, so no key, stores nothing.
CiStore :: [].{

	## Whether this run writes its marker (a pull request run with a key) and whether ci check wrote an artifact.
	Plan : { marker : Bool, artifact : Bool }

	run! : Str, (Str => Try(Str, Str)) => Try(Str, Str)
	run! = |request, host!| {
		plan : Plan
		plan =
			Json.parse(Capability.call!("ci-store-prepare", Json.to_str({ request: request }), host!)?)
				.map_err(|_| "invalid CI store plan")?
		for name in steps(plan) {
			_ = step!(name, host!)?
		}
		step!("result", host!)
	}
}

## The writes before the result, in order. The marker comes first, so a name another writer took first fails the run.
steps : CiStore.Plan -> List(Str)
steps = |plan| {
	credential = if plan.marker or plan.artifact ["mint", "exchange"] else []
	marker = if plan.marker ["marker"] else []
	artifact = if plan.artifact ["artifact", "receipt"] else []
	credential.concat(marker).concat(artifact)
}

step! : Str, (Str => Try(Str, Str)) => Try(Str, Str)
step! = |name, host!| Capability.call!("ci-store-step", Json.to_str({ name: name }), host!)

# A push run stores its artifact; a pull request run claims its name first, built or not; one with no key writes nothing.
expect steps({ marker: Bool.False, artifact: Bool.True }) == ["mint", "exchange", "artifact", "receipt"]
expect steps({ marker: Bool.True, artifact: Bool.True }) == ["mint", "exchange", "marker", "artifact", "receipt"]
expect steps({ marker: Bool.True, artifact: Bool.False }) == ["mint", "exchange", "marker"]
expect steps({ marker: Bool.False, artifact: Bool.False }) == []
