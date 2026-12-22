# XOVA Scan security reports

XOVA Presence is a controlled pilot. Report problems privately to the administrator who provided the agent or the repository maintainer. Use private vulnerability reporting if it is enabled. If no verified channel is available, ask for a private contact method without describing the issue publicly. The release owner must establish a monitored contact before customer distribution.

Include the operating system, package version, approved release serial, installation type, approximate UTC time, connection state, policy version, expected result and what occurred. Indicate whether the affected feature was discovery, the file gateway, the native hook, a local queue, the updater or a separate client action. Prefer a synthetic example that reveals no customer or personal material. Avoid sending raw profile directories, private repositories, prompts, names, paths, tokens, passwords, signed archives or keychain contents.

## If an endpoint may be affected

* Stop using the affected work integration. Contact the device and registry administrators. Request suspension and separate containment through the organization's device controls if needed. A disconnected endpoint can still have a valid, time-limited read policy.
* Retain the software digest, public verification pins and the last confirmed receipt or checkpoint. Keep protected logs and queued records intact. Do not clear state or uninstall while the incident owner is preserving evidence.
* For a suspected release key problem, pause updates and compare the artifact with independently held records. A newer version number alone is insufficient. Agree on new pins through an authenticated independent channel before returning to service.
* The incident owner should evaluate both the device and the server, including affected files, independent history and actions that the customer ran outside XOVA. Verify the fix with separate review, a new signed build, rejection of the old credential where appropriate, a reconnect test and a new controlled action. Send a private advisory through the agreed channel.

See [Presence setup and limitations](PRESENCE.md) for service, approval, offline and recovery procedures. One device key identifies an installation. It does not prove the person operating it, protect a compromised operating system or force unrelated clients to use XOVA. Never distribute a pilot key as a customer installer.

The repository checks Python code, the checked-out tree for secrets and a resolved dependency set. The optional desktop dependency chain includes a narrow exception for the [Pillow advisory](https://github.com/advisories/GHSA-rr9w-vmjp-9cg9). [The audit gate](.github/review_audit.py) reports it and fails if the conditions change, including availability of a fix. Recheck before distribution and retire the exception after a tested upgrade.
