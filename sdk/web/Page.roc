import Read
import PageBinding
import Template
import Write

# Bind an explicit route to generated read/template handles; the app owns its HTML.
Page(a) :: { binding : PageBinding, complete : a -> PageBinding }.{
	Config : PageBinding.Config

	define : Config, Read(a, b) -> Page(a)
	define = |config, read| {
		binding: PageBinding.from_read(config, read),
		complete: |input| PageBinding.from_read_with_defaults(config, read, input),
	}

	# The App.definition.pages record supplies the registered identity.
	route : { title : Str, path : Str, template : Template }, Read(a, b) -> Page(a)
	route = |config, read| define({ name: "", title: config.title, path: config.path, template: config.template }, read)

	# Complete defaults are checked by the read's input type and generated codec.
	with_defaults : Page(a), a -> Page(a)
	with_defaults = |page, input| {
		..page,
		binding: PageBinding.with_defaults_from(page.binding, (page.complete)(input)),
	}

	# Partial defaults are checked at artifact admission. Path fields cannot default;
	# use explicit integer types for numeric literals to avoid accidental decimals.
	with_query_defaults : Page(a), _ -> Page(a)
	with_query_defaults = |page, defaults| { ..page, binding: PageBinding.with_query_defaults(page.binding, defaults) }

	# Accept alternate URL query names for this page's existing non-path inputs.
	# Generated URLs and other transports use the canonical input names.
	with_query_aliases : Page(a), List(PageBinding.QueryAlias) -> Page(a)
	with_query_aliases = |page, aliases| { ..page, binding: PageBinding.with_query_aliases(page.binding, aliases) }

	# Run a small, ordered set of fixed-empty-input commands before this page's read.
	# The native page adapter invokes each command through its ordinary command authority.
	before_read : Page(a), Write({}, b) -> Page(a)
	before_read = |page, command| {
		..page,
		binding: PageBinding.before_read(page.binding, command.name()),
	}

	# Render this page's normal template and input with a read-only fallback query
	# when a preparation command fails. Admission verifies both query schemas match.
	on_prepare_failure : Page(a), Read(a, b) -> Page(a)
	on_prepare_failure = |page, fallback| {
		operation = fallback.metadata()
		{
			..page,
			binding: PageBinding.on_prepare_failure(page.binding, operation.name),
		}
	}

	# Subscribe to database changes through the platform's Datastar SSE transport.
	live : Page(a) -> Page(a)
	live = |page| { ..page, binding: PageBinding.live(page.binding) }

	# Also refresh reads whose external or time-dependent results can change without
	# a database write. Admission bounds the server interval to 1–60 seconds.
	live_refresh_every : Page(a), U64 -> Page(a)
	live_refresh_every = |page, milliseconds| {
		..page,
		binding: PageBinding.live_refresh_every(page.binding, milliseconds),
	}

	# Render an app-owned page with the same decoded input when this page fails on
	# the server, such as a storage or worker failure. The page must also be
	# registered in App.definition.pages. The host keeps the 5xx status, logs the
	# original failure and checks the fallback query's ordinary authority; nothing
	# about the failure reaches the fallback.
	on_failure : Page(a), Page(a) -> Page(a)
	on_failure = |page, fallback| {
		..page,
		binding: PageBinding.with_failure_page(page.binding, fallback.register()),
	}

	register : Page(a) -> PageBinding
	register = |page| page.binding
}
