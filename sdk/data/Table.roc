# The storage declaration a model attaches to itself. Every model is a table;
# only a model with business keys writes one:
#
#     AdDay := { metrics : Ref(AdMetrics), date : Str }.{
#         table : Table(AdDay, _)
#         table = Table.keyed(
#             |row| {
#                 by_date: Table.unique({ metrics: row.metrics, date: row.date }),
#             },
#         )
#     }
#
# Nothing here is a runtime value. Reflection reads the row model and the keys
# from this type, so the selector is typed by the model itself: a key naming a
# column the model lacks does not compile. The annotation pins the row, which
# keeps that error on the model rather than in generated code.
# Nominal markers close the variant universe before storage reflection crosses
# the host boundary; the constructors still require records of selected columns.
UniqueKey(fields) := [Unique(List(fields))]

NonUniqueKey(fields) := [NonUnique(List(fields))]

PageKey(partition, order) := [PageBy(List(partition), List(order))]

RollupKey(group, measures) := [Rollup(List(group), List(measures))]

OwnerColumn(column) := [Owner(List(column))]

Table(row, keys) :: { row_witness : List(row), key_witness : List(keys) }.{
	# A table with no business keys. The platform supplies this for any model that
	# declares no `table`, so applications never need to write it.
	plain : {} -> Table(row, {})
	plain = |{}| { row_witness: [], key_witness: [] }

	keyed : (row -> keys) -> Table(row, keys)
	keyed = |_select| { row_witness: [], key_witness: [] }

	# Keys select a record of the model's own columns. Closed tags keep the kind
	# and the columns in the type, where reflection reads them. In Roc `{ date }`
	# is a block evaluating to `date`, so a one-column key is written
	# `{ date: row.date }`; the record-only parameter rejects the block form. A key
	# label must name the column it reads, which admission also checks.

	# SQLite enforces the tuple on every insert and update. Platform deletion does
	# not release it, and nullable text components follow SQLite semantics.
	unique : { ..fields } -> UniqueKey({ ..fields })
	unique = |_selected| Unique([])

	# An equality tuple the host admits for selection and ordering. It enforces
	# nothing about the data.
	non_unique : { ..fields } -> NonUniqueKey({ ..fields })
	non_unique = |_selected| NonUnique([])

	# A live page with an equality partition, an ascending integer order and
	# an upper bound on that order. The host appends the row ID to break ties.
	page_by : { ..partition }, { ..order } -> PageKey({ ..partition }, { ..order })
	page_by = |_partition, _order| PageBy([], [])

	# A live page in row ID order, across the operation's visible rows.
	page_by_id : {} -> PageKey({}, {})
	page_by_id = |{}| PageBy([], [])

	# Totals the platform keeps from this table's rows, grouped by some of its
	# columns and read like a table of their own:
	#
	#     daily: Table.rollup(
	#         { created_time: Table.day(row.created_time), repo: row.repo },
	#         { runs: Table.count, duration: Table.sum(row.duration) },
	#     )
	#
	# Every write to the table adjusts them in the same transaction, a deleted row
	# is outside them, and a group with no rows left disappears. A group column is
	# `column: row.column`, or an integer time bucketed with `Table.hour`,
	# `Table.day` or `Table.week` (UTC; weeks start on Monday). A measure counts
	# rows or sums an integer column, which it is named after.
	rollup : { ..group }, { ..measures } -> RollupKey({ ..group }, { ..measures })
	rollup = |_group, _measures| Rollup([], [])

	# The column holding the person a row belongs to, declared as the entry
	# `owned_by`, e.g. `owned_by: Table.owner({ owner: row.owner })`. It selects
	# exactly one text column, labelled with the column it reads, and a model has
	# at most one. The rendered company policy scopes an `Employees` command that
	# updates or soft-deletes these rows to the row's owner, unless the command
	# declares `.any_owner(model)`; admins are not scoped. Declared page paths get
	# an owner-prefixed index for that scope.
	owner : { ..column } -> OwnerColumn({ ..column })
	owner = |_selected| Owner([])

	hour : I64 -> [Hour(I64)]
	hour = |time| Hour(time)

	day : I64 -> [Day(I64)]
	day = |time| Day(time)

	week : I64 -> [Week(I64)]
	week = |time| Week(time)

	count : [Count]
	count = Count

	sum : I64 -> [Sum(I64)]
	sum = |value| Sum(value)
}
