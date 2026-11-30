# Banking Operations and Message Passing

This section covers part (ii) of the project, which is how the ATM (client) and the bank (server) send messages back and forth to do deposits, withdrawals and balance checks once the secure channel is set up. Everything is written in C++17 with plain POSIX sockets. We didn't use any outside crypto libraries. SHA-256, HMAC and the random number generator are all our own code.

## How to build and run

```
make            # builds bank_server, client, and tests
make test       # runs the tests
./bank_server 5555 accounts.txt
./client 127.0.0.1 5555     (in another terminal)
```

If `accounts.txt` doesn't exist the server creates two demo accounts: 1001 / PIN 1234 with $500, and 1002 / PIN 4321 with $50.

## Overall flow

1. The ATM opens a TCP connection to the bank.
2. Both sides run the handshake (`handshake.cpp`) and end up with the same 32 byte master secret.
3. Both sides build a `SecureChannel` from that secret. From this point on every message goes through the channel.
4. The ATM sends a LOGIN request with the account number and PIN. The bank checks them.
5. The ATM sends BALANCE, DEPOSIT or WITHDRAW requests, and the bank answers each one.
6. The ATM sends LOGOUT and the connection closes.

The protocol is strictly request/response. The ATM sends one request and waits for exactly one reply before it sends the next request. That keeps both sides in lockstep, which matters for the sequence numbers explained below.

## Message format

TCP is just a stream of bytes, so first we need a way to tell where one message stops and the next starts. Every frame on the wire starts with a 4 byte length (big endian) followed by that many bytes (`net.cpp`). We cap frames at 64 KB so a bad client can't make the server try to allocate gigabytes of memory.

Inside the encryption, a banking message is a set of `key=value` lines:

```
op=WITHDRAW
amount=2000
```

| Request (ATM to bank) | Fields |
|---|---|
| LOGIN | account, pin |
| BALANCE | none |
| DEPOSIT | amount |
| WITHDRAW | amount |
| LOGOUT | none |

Every response has `status` (OK or ERROR) and `msg`. Successful BALANCE, DEPOSIT and WITHDRAW replies also include `balance`.

Money is always sent as a whole number of **cents** (so $20.00 goes over the wire as 2000). We did this so we never use floating point for money, because something like 0.1 + 0.2 doesn't come out exact as a float. The ATM converts what the user types (like "12.50") into cents, and the server only accepts plain digit strings.

## The secure channel (record layer)

Once the handshake is done, `channel.cpp` derives four keys from the master secret:

```
enc key client->server = SHA256(master || "enc client->server")
enc key server->client = SHA256(master || "enc server->client")
mac key client->server = SHA256(master || "mac client->server")
mac key server->client = SHA256(master || "mac server->client")
```

There are separate keys for each direction, and the encryption keys are separate from the MAC keys. That way the same key is never used for two different jobs.

To send a message:

```
ciphertext = Encrypt(enc_key, message)
tag        = HMAC-SHA256(mac_key, seq || ciphertext)
frame      = ciphertext || tag
seq        = seq + 1
```

To receive a message, we recompute the tag using our own copy of the receive sequence number and compare it to the tag that came in (constant time compare). If they don't match we stop right there, never decrypt anything, and the server hangs up. This is encrypt-then-MAC, which is the order that's considered safe.

The sequence number is a 64 bit counter, and the important thing is that **it never goes over the wire**. Each side just counts how many records it has sent and received. This gives us three protections:

- **Tampering.** Changing even one bit of the ciphertext makes the HMAC wrong.
- **Replay.** If an attacker records a "deposit $1" record and sends it again, the receiver is now expecting the next sequence number, so the HMAC doesn't match. This is a big deal for a bank, since replaying a deposit or a withdrawal would change someone's balance.
- **Reordering or dropping records.** Same reason. The receiver's counter won't line up.

SSH does the same thing with an implicit sequence number in its MAC, and that's where we got the idea.

HMAC is implemented in `hmac.cpp` exactly as in RFC 2104, on top of our own SHA-256 (`sha256.cpp`). We checked both against the official test vectors (the FIPS "abc" vector and RFC 4231 test case 2).

## Server side (the bank)

`server.cpp` accepts connections and starts a new thread for each ATM, so several ATMs can be connected at once. All the account data lives in a `Bank` object (`bank.cpp`) protected by one mutex. So if two ATMs withdraw from the same account at the same time, one of them finishes completely before the other one starts, and the balance can't get messed up by a race condition.

Each connection's state is just "which account is logged in" (empty until LOGIN works). `process_request()` in `session.cpp` takes one request and returns one response. The rules it enforces:

- You can't do BALANCE, DEPOSIT or WITHDRAW unless you're logged in.
- Account numbers must be 4 to 12 digits and PINs 4 to 6 digits, otherwise the request is rejected before we look anything up.
- A wrong PIN and an account that doesn't exist get the same error message, so an attacker can't use the error to find out which account numbers are real.
- After 3 wrong PINs in a row the account is locked. The counter is saved to the file, so restarting the server doesn't reset it.
- Amounts have to be positive. Withdrawals are capped at $1,000 and deposits at $10,000 per transaction.
- You can't withdraw more than your balance.

The server never trusts the client to check any of this. The ATM does some checks too, but only so the user gets nicer error messages. The server checks everything again, because someone could write their own fake ATM.

### Storing accounts

Accounts are kept in a text file, one per line:

```
<account> <salt hex> <PIN hash hex> <balance in cents> <failed attempts>
```

We don't store the PINs themselves. Each account has a random 16 byte salt, and we store SHA-256 of the salt plus the PIN, iterated 10,000 times. A 4 digit PIN only has 10,000 possibilities, so this can't stop a determined attacker who steals the file. It does make that attack slower, and the salt means two people with the same PIN end up with different hashes.

Every change gets written to a temp file first, which is then renamed over the real one, so a crash halfway through saving can't wipe out the accounts. Every login attempt and transaction is also appended to `accounts.txt.log` as an audit trail.

## Client side (the ATM)

`client.cpp` connects, runs the handshake, asks for the account number and PIN, then shows a menu (check balance / deposit / withdraw / quit). If the bank ever sends back a record that fails the MAC check, the ATM reports a security error and quits instead of trusting the reply.

## Random numbers

`rng.cpp` is a hash based generator. It keeps a secret 32 byte state and outputs SHA256(state || counter) blocks. After every request the state is replaced with SHA256(state || "next"), so even if someone stole the current state later on, they couldn't work backwards to outputs (and session keys) we already used. The initial seed comes from `/dev/urandom` mixed with the time and process ID. It's used for the handshake nonces and the PIN salts.

## Testing

`tests.cpp` runs 27 checks, including:

- SHA-256 and HMAC against published test vectors
- message encode/decode and amount parsing (rejects things like "1.234", "-5", "abc")
- all the bank rules: no balance before login, wrong PIN, overdraft, over the limit, lockout after 3 bad PINs, balance saved to disk
- a full session over the real channel
- **tamper test**: flip one bit in a record, and the server rejects it and closes the connection
- **replay test**: send the same deposit record twice, and the second one is rejected and the deposit is only counted once

## What plugs in from the other parts

The banking code doesn't depend on which cipher or key exchange we use. There are two places where the other parts of the project connect:

- `cipher.cpp`, in `make_cipher()`: returns the symmetric cipher (DES etc.) that the channel uses.
- `handshake.cpp`: has to return the same 32 byte master secret on both sides. This is where the ECC key exchange and the server signature go.

As long as those two keep the same interface, nothing in the banking code needs to change.
