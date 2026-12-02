# Using Zeitgeist

The Windows listener accepts authenticated firewall requests from a paired Linux helper on IPv4 UDP port 41001. The helper needs a return path for the listener’s UDP replies. Each grant opens a protected port temporarily for the source address the listener sees. The application on that port still handles its own authentication. [Windows listener](windows-service.md) · [Linux helper](linux-helper.md)
(TODO- Have listening port change on runtime)


## Enrollment and privileges

Pairing uses an eight-digit code from a local Windows administrator. The helper authenticates the listener and saves its identity under the address or DNS name used during pairing. Windows records the helper’s public key. On success, the helper prints that public key so the administrator can identify the enrollment for later revocation.

A generated code expires after two minutes. A code supplied by the administrator on standard input stays active for the life of that listener process. Both allow up to five attempts. Successful enrollment consumes the code, and requesting another code replaces the previous one.

**Treat each enrolled helper key as an administrative credential.** If an authenticated grant includes optional command text, the listener passes it to PowerShell with the privileges of the elevated console account or the LocalSystem service. The text is visible on the network. The listener discards PowerShell output and errors. The helper’s receipt reports only whether the firewall grant was accepted.

(TODO- Have a setting to launch listener in unauthenticated mode, which allows anyone to send commands)

## Request a firewall grant

On an already paired helper, list the saved listeners. Use the ID from that table or the same address or name used at pairing. For example, if the target has ID `01` and the protected application uses port 41011, request a 30-second grant with these commands.

```sh
zeitgeist-knock list
zeitgeist-knock knock 01 -p 41011 -t 30
```

After `Granted for 30 seconds`, connect to the application through its usual client. If it is unreachable, check that the application is listening on that port and that effective Windows Firewall policy allows the connection.

- A grant covers **both TCP and UDP** on the requested port. The helper accepts ports 1 through 65535, or `a` for all TCP and UDP ports. Clients sharing a NAT address can share the grant because the listener sees the translated address.
- Grants **default to 30 seconds**. The accepted range is 1 through 3600 seconds. Windows removes the dynamic filters when the listener exits or crashes.
- For a batch, the helper reports each target’s result. Successful grants take effect individually. A one-shot command exits with a nonzero status if any target fails.

## Manage saved listeners

Run `zeitgeist-knock` by itself to open its interactive shell. At the `zeitgeist>` prompt, enter commands without the executable name. Use `help` to see the commands and `exit` or `quit` to close the shell.

`list` shows a saved listener’s two-digit hexadecimal ID, hostname, and IPv4 addresses. IDs run from `01` through `ff` and remain assigned until deletion. For an older IP-only entry, pairing again records the hostname. If an older inventory contains more than 255 entries, excess entries show `--` until a slot becomes available.

`zeitgeist-knock delete 01` removes that entry and its credential from this helper. To withdraw access on the listener, revoke the client public key on Windows. Revocation affects future requests. Existing grants remain active until expiry or listener shutdown. [Windows revocation and shutdown](windows-service.md#revoke-access-and-stop-the-listener)
