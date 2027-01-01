# Helping with Ice

Thank you. Ice watches the network of a Mac around the clock, so two things matter more than any feature: the network goes on, and nothing that Ice shows is wrong.

## Something is broken

[Open an issue](https://github.com/mihaicristianfarcas/ice/issues/new/choose). Say what you did, what you saw, and what you expected. Without an account there, write to ice@mihaicristian.dev.

**Issues are public, and a connection says a lot about you.** Before you add a picture, a log or a `.pcap` file, take out names of sites, addresses, the name of your Wi-Fi and hardware addresses. Never attach `ice.sqlite`.

A way around a rule, or into what Ice keeps, belongs in a [private report](SECURITY.md).

## You want to change something

For more than a small fix, open an issue first and say what you want to change and why. It saves us both time.

1. [Building Ice](docs/BUILDING.md) says how to start. Most changes need no developer account.
2. Read [AGENTS.md](AGENTS.md). It has what must never break, and each rule is there because something did. It counts for people and for AI agents.
3. Put what can be tested into `IceKit`, with a test named by what it promises. Something new that reads bytes from strangers gets an entry in `FuzzTests`.
4. Look at a change of the interface in **Ice Dev**, in light and dark.
5. Change the page that describes what you changed.
6. Open a pull request. Its form asks for the rest.

**Only made-up traffic.** Tests, pictures and examples use names like `shop.example`, the addresses `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` and `2001:db8::/32`, and hardware addresses that begin with `00:00:5e:00:53`. Nothing from a real network, also not your own.

**What won’t be taken:** anything that sends something about the reader’s traffic away, that lets an AI agent block or allow something, or that skips the check of a server’s certificate.

An AI agent may write your change. You answer for it as if you had written it yourself.

## Licence

What you add comes under the [GPL-3.0](LICENSE), like the rest of Ice. Code or data from somewhere else needs terms that fit with it, and a line in [THIRD_PARTY.md](THIRD_PARTY.md).
