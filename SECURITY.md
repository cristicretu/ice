# Security

Part of Ice runs as root and sees every connection of a Mac. So please report what you find, and do it privately.

## Report something

Use [Report a vulnerability](https://github.com/mihaicristianfarcas/ice/security/advisories/new) on the **Security** page, or write to ice@mihaicristian.dev. Please don’t open an issue for it.

Say what somebody needs for it (another program on the Mac, the same network, a website), what they get, and how to see it happen. Use made-up traffic. You’ll be named in the fix if you like.

Only the newest version gets fixes. Nobody outside has audited Ice.

## What Ice promises

- **A rule can’t be walked around.** While rules are on, the first bytes of a TCP connection wait until the site’s name is known, a quarter of a second at most. A Block goes by the app’s bundle ID or its signature, so either is enough. An Allow needs both, or the very same file if nobody signed it.
- **Only Ice talks to Ice.** macOS checks every message between the app and its extension against a code requirement: Apple’s certificates, the team and the bundle ID.
- **What Ice saw stays private.** Its files can only be read by their owner. The certificate’s key is in the Keychain, where only Ice gets to it. Nothing about traffic leaves the Mac.
- **Reading along doesn’t weaken a connection.** macOS checks the real server’s certificate before anything is sent, and that can’t be turned off. Ice’s own certificate counts for websites only, and its key is made on your Mac.
- **Only a newer Ice takes the place of this one.** An update needs Developer ID and the team of Ice, whoever runs the server it came from.
- **An AI agent can only ask.** It gets no tool that blocks, allows or changes anything.
- **Bytes from strangers stay harmless.** Whatever a server or an app sends, it may not crash, freeze or fill up Ice.

A way to break one of these is what I want to hear about most.

## What it can’t promise

- **Against root.** Who is an administrator on the Mac can turn the extension off.
- **When the extension dies.** macOS takes about 6 seconds to start it and its filter again, and for about a third of a second after an update. Until then some connections go past the rules.
- **Hidden names.** With Encrypted Client Hello a site shows another name, and Ice goes by that one. Names in HTTP/3 are only checked while that is turned on.
- **Warnings are hints.** That Ice points nothing out doesn’t mean that nothing is there.

[AGENTS.md](AGENTS.md#known-limits) has the full list of known limits. They aren’t secrets, and need no private report.
