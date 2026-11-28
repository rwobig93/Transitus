// transitus:capabilities
// api = ["sessions:read", "profiles:write"]
// transitus:parameters
// description = "Create a keepalive profile unless one with that name exists"
// [[parameter]]
// name = "name"
// type = "string"
// label = "Profile name"
// description = "Name of the keepalive profile to create"
// default = "Keepalive"
// [[parameter]]
// name = "seconds"
// type = "integer"
// label = "Seconds between probes"
// description = "Seconds between keepalive probes, 1 to 86400"
// default = 30
// min = 1
// max = 86400

// Creates a keepalive profile that probes the SSH connection every few seconds, unless a
// keepalive profile with that name exists, so running it twice changes nothing. It is granted
// no files, programs, endpoints or tabs.
// The API assigns the new profile's id and schema version, so the call leaves them out.
// Sessions get it through a protocol profile that names it, the default one or another.
//
// Arguments (transitus.args, all optional):
//   name     name of the profile                                  (default Keepalive)
//   seconds  seconds between probes, 1 to 86400                   (default 30)

(async () => {
	const args = transitus.args;
	const name = args.name || "Keepalive";
	const seconds = Number(args.seconds || "30");

	const existing = await transitus.profiles.list({ kind: "keepalive" });
	if (existing.some((entry) => entry.name === name)) {
		console.log(`unchanged ${name}`);
		return;
	}
	await transitus.profiles.create({
		kind: "keepalive",
		profile: {
			kind: "keepalive",
			name,
			protocol_keepalive: { secs: seconds, nanos: 0 },
		},
	});
	console.log(`created ${name}`);
})();
