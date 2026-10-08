// transitus:capabilities
// api = ["sessions:read", "profiles:write"]

// Creates a keepalive profile that probes the SSH connection every few seconds, unless a
// keepalive profile with that name exists, so running it twice changes nothing. It is granted
// no files, programs, endpoints or tabs.
//
// Arguments (transitus.args, all optional):
//   name     name of the profile                                  (default Keepalive)
//   seconds  seconds between probes, 1 to 86400                   (default 30)
//   default  "true" to make it the default keepalive profile

(async () => {
	const args = transitus.args;
	const name = args.name || "Keepalive";
	const seconds = Number(args.seconds || "30");

	const existing = await transitus.profiles.list({ kind: "keepalive" });
	let profile = existing.find((entry) => entry.name === name);
	if (profile) {
		console.log(`unchanged ${name}`);
	} else {
		// The API assigns the id and schema version, so any values do for them.
		profile = await transitus.profiles.create({
			kind: "keepalive",
			profile: {
				kind: "keepalive",
				id: "00000000-0000-0000-0000-000000000000",
				name,
				schema_version: 1,
				protocol_keepalive: { secs: seconds, nanos: 0 },
			},
		});
		console.log(`created ${name}`);
	}

	if (args.default === "true") {
		await transitus.profiles.set_default({ kind: "keepalive", id: profile.id });
		console.log(`default: ${name}`);
	}
})();
