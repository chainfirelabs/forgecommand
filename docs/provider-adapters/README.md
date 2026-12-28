# Provider adapters

`ProviderAdapter` defines provider-neutral branch and change-request inspection plus guarded mutation methods. `GitHubProvider` uses the GitHub Command-Line Interface (CLI) Application Programming Interface (API); `GitLabProvider` uses the GitLab CLI API. Credentials are referenced only by profile name and never stored in SQLite, packets, logs, or prompts.

In the current SHADOW release, every mutation method rejects execution. Remote operation records carry expected and intended Secure Hash Algorithm (SHA) commit identifiers so an ambiguous timeout can be reconciled. An actual commit equal to the intended commit means the operation succeeded; equality with the old commit allows a reviewed retry; any other commit is divergence and stops automation.
