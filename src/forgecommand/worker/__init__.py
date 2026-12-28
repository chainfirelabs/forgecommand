"""The ForgeCommand worker (Stage 18a, D-037, D-043): a small service that runs on another machine (or, as the first live proof, on the controller's own machine as its own user),
connects out to the controller over mutual TLS, takes the jobs the controller offers and returns what it did as evidence.

The worker is untrusted by the controller.  It holds no git credentials and reaches no git host: the controller ships the exact commit as a bundle and receives one commit back as a
bundle.  It runs every agent inside the same sandbox the controller uses, with a ledger of its own (``worker.ledger``), so nothing here shares a file with the controller.
"""
