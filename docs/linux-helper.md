# How to use
Running the binary with no flags drops you into a shell. Run "help" to see all avalible commands. (TODO- Document anything here myself)

# Install the Linux helper

The helper is a command-line program.

## Install for one user

Build the Linux Release target on the destination, or copy `build/out/linux/zeitgeist-knock` from a Linux build host with a compatible architecture and runtime. On the destination, run these commands from the directory containing that binary. [Linux build instructions](../build/README.md#linux-helper)

```sh
install -d "$HOME/.local/bin"
install -m 0755 ./zeitgeist-knock "$HOME/.local/bin/zeitgeist-knock"
"$HOME/.local/bin/zeitgeist-knock" --help
"$HOME/.local/bin/zeitgeist-knock" list
```


## Locate and protect credentials

The helper stores credentials under `$XDG_CONFIG_HOME/zeitgeist` when `XDG_CONFIG_HOME` is set and nonempty. Otherwise it uses `$HOME/.config/zeitgeist`. The path must be absolute. Pairing creates the directory with mode `0700` and credential files with mode `0600`. The helper checks ownership and rejects group or other access when loading a key.

Use the same Linux user and configuration path for later requests. If an expected listener is missing from `list`, check those two values first. Each key can authorize privileged actions on its Windows listener. To retire the helper, revoke its enrolled public keys on the corresponding listeners before deleting its local entries. [Revocation](windows-service.md#revoke-access-and-stop-the-listener)
