import Capability

## The forge step of `day2 instance plan` and `day2 instance apply`: the instance's forge org, as day2.json derives it.
## The CLI renders the desired state into the roots request: `<org>/day2-ci` and `<org>/<id>` for every app, the
## canonical `main` protection rule each carries, the org team the deploy reads need, app CI's rendered workflow file
## and its scoped-workflow registration. The roots session's mode fixes the forge's, and the host refuses a step out of
## order and admits every write against the desired state. This recipe owns the order: the repositories exist before
## their rules and team access, a rule allows the bot's push before the workflow is committed, and the workflow exists
## before its registration requires it. It runs before the roots read any credential, since the project root and each
## app edge read their repositories.
InstanceForge :: [].{

	## Read-only, with the plan's read token: report every difference that token can see. A step that fails is recorded
	## and the next still runs, so one unreadable subject never hides another; the roots plan either way.
	plan! : (Str => Try(Str, Str)) => Try({}, Str)
	plan! = |host!| {
		_ = Capability.call!("instance-forge-prepare", "{}", host!)?
		for name in steps {
			_ = step!(name, host!)?
		}
		Ok({})
	}

	## As the forge bot: check the token's identity, then reconcile each step in order, stopping at the first that fails.
	## A failed app repository is recorded against that app and its step goes on: only that app's roots then stop.
	## Bool.True when the forge reconciled, apart from such app failures; otherwise no root runs.
	apply! : (Str => Try(Str, Str)) => Try(Bool, Str)
	apply! = |host!| {
		_ = Capability.call!("instance-forge-prepare", "{}", host!)?
		reconciled!(["identity"].concat(steps), host!)
	}
}

## The steps a plan and an apply share, in order.
steps : List(Str)
steps = ["repositories", "protection", "team", "workflow", "registration"]

## Each step in order; stop at the first that fails and say whether every one reconciled.
reconciled! : List(Str), (Str => Try(Str, Str)) => Try(Bool, Str)
reconciled! = |names, host!| match names {
	[] => Ok(Bool.True)
	[name, .. as rest] => if step!(name, host!)? reconciled!(rest, host!) else Ok(Bool.False)
}

## Run one step; Bool.True when it succeeded.
step! : Str, (Str => Try(Str, Str)) => Try(Bool, Str)
step! = |name, host!| {
	raw = Capability.call!("instance-forge-step", Json.to_str({ name: name }), host!)?
	ran : { ok : Bool }
	ran = Json.parse(raw).map_err(|_| "invalid forge step result")?
	Ok(ran.ok)
}
