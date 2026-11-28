// transitus:capabilities
// api = ["ui:prompt"]
// transitus:parameters
// description = "Ask where a release should go and confirm before doing it"

// Asks where a release should go and then asks for a confirmation, the way a script checks with
// the user before it does something it cannot undo. It is granted no files, programs, endpoints
// or tabs, only the right to ask questions.
//
// Every question has a `default`, so the script also runs where nobody can answer (a scheduled
// run, `transitus-cli run-script --non-interactive`): the dialogs are skipped and the defaults
// are used. A question without a default would fail there with `unavailable`.
//
// The last line printed is `confirmed <target>`, `declined <target>` or `cancelled`.

(async () => {
	const target = await transitus.ui.select({
		title: "Release",
		message: "Where should the release go?",
		options: [
			{ value: "lab", label: "Lab", description: "Throwaway hosts" },
			{ value: "staging", label: "Staging" },
			{ value: "prod", label: "Production", description: "Serves customers" },
		],
		default: "lab",
	});
	if (!target.submitted) {
		console.log("cancelled");
		return;
	}

	const production = target.value === "prod";
	const answer = await transitus.ui.confirm({
		title: "Release",
		message: `Release to ${target.value}?`,
		yes_label: "Release",
		no_label: "Not now",
		danger: production,
		default: !production,
	});
	console.log(`${answer.confirmed ? "confirmed" : "declined"} ${target.value}`);
})();
