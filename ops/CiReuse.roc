import Capability

## `day2 ci reuse`: the second step of an app's org-scoped CI run, after fetch and before check. The CLI hands over a
## request naming the run's directory and the instance's case count; the host reads the run's record, the job token and
## the store inputs, refuses any step out of order, and fails the command on misconfiguration. A pull request run never
## reuses. For main's push run this recipe owns the order: the forge's record of this run (it names the CI repository),
## git-oidc's token and Google STS's read-only token; then store's main lane, its listing under the key and each of its
## stored attempts, newest first, through the lane's custody steps until one is accepted; and only once every one was
## refused, the pull request lane the same way, whose custody also reads each run's marker and binds its head's whole
## tree. Then the result, which writes what check reads. Every step that misses ends the lookup, and the result always
## runs, so a miss never fails the run.
CiReuse :: [].{

	## Whether this is a push run, which looks under its key.
	Plan : { lookup : Bool }

	## A lookup step's outcome: whether the lookup ended with nothing reused.
	Reply : { missed : Bool }

	## The stored attempts one lane's listing adds, in the order they will be tried, each in that lane (`main` or
	## `pull_request`).
	Listed : { missed : Bool, candidates : List({ lane : Str, run : U64, attempt : U64 }) }

	## One custody step of a stored attempt: whether it refused that attempt, and whether the lookup ended.
	Custody : { missed : Bool, refused : Bool }

	run! : Str, (Str => Try(Str, Str)) => Try(Str, Str)
	run! = |request, host!| {
		plan : Plan
		plan =
			Json.parse(Capability.call!("ci-reuse-prepare", Json.to_str({ request: request }), host!)?)
				.map_err(|_| "invalid CI reuse plan")?
		if plan.lookup {
			_ = lookup!(host!)?
		}
		step!("result", host!)
	}

	## The lookup's steps, until one ends it: the credentials, then each lane in turn. The pull request lane is listed
	## only after every main attempt was refused, so nothing below `pr/` can keep a main result from being reused.
	lookup! : (Str => Try(Str, Str)) => Try({}, Str)
	lookup! = |host!| {
		for name in ["run", "mint", "exchange"] {
			reply : Reply
			reply = Json.parse(step!(name, host!)?).map_err(|_| "invalid CI reuse step")?
			if reply.missed {
				return Ok({})
			}
		}
		for lane in ["main", "pull_request"] {
			listed : Listed
			listed = Json.parse(step!("list", host!)?).map_err(|_| "invalid CI reuse listing")?
			if listed.missed {
				return Ok({})
			}
			for candidate in listed.candidates {
				if candidate.lane != lane {
					return Err("invalid CI reuse listing")
				}
				examined = examine!(custody_steps(lane)?, host!)?
				# A refused attempt gives way to the next; an accepted one, or a miss, ends the lookup.
				if examined.missed or !examined.refused {
					return Ok({})
				}
			}
		}
		Ok({})
	}

	## One stored attempt, through `steps` in order. The first step that refuses the attempt, or ends the lookup, stops
	## it; an attempt through every step is accepted.
	examine! : List(Str), (Str => Try(Str, Str)) => Try(Custody, Str)
	examine! = |steps, host!| {
		for name in steps {
			custody : Custody
			custody = Json.parse(step!(name, host!)?).map_err(|_| "invalid CI reuse custody step")?
			if custody.missed or custody.refused {
				return Ok(custody)
			}
		}
		Ok({ missed: Bool.False, refused: Bool.False })
	}
}

## A stored attempt's custody steps, in the deploy reader's order: the forge's record of its run (a push run on main,
## or a pull request run, as its lane says), the forge's archive of that run's commit (whose app/ source inputs must be
## this run's), its receipt, its artifact and the artifact's bytes, then its run again. A pull request run's attempt
## also needs that run's own marker, which says it built, right after its run: any pull request run could have created
## the other names. And it binds its head commit's whole git tree to this run's head tree after its source: every file
## its check step read must be main's own. Any other lane is not the host's.
custody_steps : Str -> Try(List(Str), Str)
custody_steps = |lane| {
	stored = ["receipt", "artifact", "download", "attempt"]
	if lane == "main" {
		Ok(["candidate", "source"].concat(stored))
	} else if lane == "pull_request" {
		Ok(["candidate", "marker", "source", "tree"].concat(stored))
	} else {
		Err("invalid CI reuse listing")
	}
}

step! : Str, (Str => Try(Str, Str)) => Try(Str, Str)
step! = |name, host!| Capability.call!("ci-reuse-step", Json.to_str({ name: name }), host!)

# The main lane binds app/ alone. The pull request lane reads its run's marker before any archive, and binds its head's
# whole tree right after its source, before any object.
expect custody_steps("main") == Ok(["candidate", "source", "receipt", "artifact", "download", "attempt"])
expect custody_steps("pull_request")
	== Ok(["candidate", "marker", "source", "tree", "receipt", "artifact", "download", "attempt"])
expect custody_steps("fork").is_err()
