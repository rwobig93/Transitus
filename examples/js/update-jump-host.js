// transitus:capabilities
// api = ["sessions:read", "sessions:write"]
// transitus:parameters
// description = "Point the matching sessions at a jump host, previewing the changes first"
// [[parameter]]
// name = "jump"
// type = "string"
// label = "Jump host"
// description = "Name of the session to use as the jump host"
// required = true
// [[parameter]]
// name = "match"
// type = "string"
// label = "Name contains"
// description = "Text the names of the sessions to change must contain"
// required = true
// [[parameter]]
// name = "apply"
// type = "boolean"
// label = "Save the changes"
// description = "Without it the script only lists what it would change"
// default = false

// Points every SSH session whose name contains a filter at a jump host (another saved
// session), changing nothing unless `apply=true` is passed. It reads and saves sessions through
// the automation API and is granted nothing else: no files, programs, endpoints or tabs.
//
// Arguments (transitus.args):
//   jump    name of the session to use as the jump host            (required)
//   match   text the names of the sessions to change must contain   (required)
//   apply   "true" to save the changes; otherwise it only lists them

(async () => {
	const args = transitus.args;
	if (!args.jump || !args.match) {
		throw new Error("pass jump=<session name> and match=<text in the names to change>");
	}
	const apply = args.apply === "true";

	const sessions = await transitus.sessions.list();
	const jumpHost = sessions.find((session) => session.name === args.jump);
	if (!jumpHost) {
		throw new Error(`no session named ${args.jump}`);
	}

	let changed = 0;
	for (const session of sessions) {
		const isSsh = session.protocol.protocol === "Ssh";
		if (!isSsh || session.id === jumpHost.id || !session.name.includes(args.match)) {
			continue;
		}
		const current = session.protocol.proxy;
		if (current && current.kind === "Session" && current.value === jumpHost.id) {
			console.log(`unchanged ${session.name}`);
			continue;
		}
		if (apply) {
			const protocol = { ...session.protocol, proxy: { kind: "Session", value: jumpHost.id } };
			await transitus.sessions.update({ session: { ...session, protocol } });
		}
		changed += 1;
		console.log(`${apply ? "updated" : "would update"} ${session.name}`);
	}
	console.log(`done: ${changed} ${apply ? "updated" : "to update (pass apply=true to save)"}`);
})();
