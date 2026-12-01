# Tiradentes CTF

**Category:** Reverse Engineering
**Flag format:** `flag{...}`

## Historical Context

The Inconfidência Mineira was an independence movement that emerged in 1789 in the captaincy of Minas Gerais, Brazil, during Portuguese colonial rule. Driven by high taxes, economic oppression, and dissatisfaction with the Portuguese Crown, a group of intellectuals, military officers, and local elites plotted to establish an independent republic. Among its most notable members was Joaquim José da Silva Xavier, known as Tiradentes, who became the movement's most recognized symbol. The conspiracy was ultimately discovered by the Portuguese authorities, leading to arrests and severe punishments.

## Your Objective

You are one of the participants in the Minas Gerais Conspiracy (Inconfidência Mineira). At the request of General Tiradentes, your mission is to infiltrate the program used by the Portuguese Crown to manage taxes and confidential communications. It is located at `src/ctf.c`.

Compile `ctf.c` using GCC or Clang (see the commands below). Your task is to get past the login, extract the cryptographic key used to secure communications, decrypt the intercepted message, and retrieve your flag.

## Build

Using GCC:

```bash
gcc src/ctf.c -o ctf
```

Using Clang:

```bash
clang src/ctf.c -o ctf
```

## Usage

Run the program from the directory that contains `ascii.txt`:

```bash
./ctf
```

1. The program asks for a passkey. Finding it is part of the challenge.
2. After a successful login, the intercepted conversation of the Royal Council is displayed in a terminal interface.
3. When the meeting ends, the program prints an encrypted message in hexadecimal and exits.

Once you have decrypted the message and recovered the flag, submit it to the program as an argument:

```bash
./ctf 'flag{...}'
```

If the flag is correct, a success message is displayed.

## Notes

* The flag is randomly generated on every run of `./ctf`. Decrypt the message from your latest run before checking it, because running the program again creates a new flag.
* The program keeps the encrypted flag in a `.ctf.state` file in the current directory, so the check works between runs. Delete it to reset the challenge.
* No hint is hidden in the compiled binary's plain strings. You will need to analyze how the program works.

## Requirements

* GCC or Clang
* A Linux or Termux terminal with ANSI escape sequence support
* No external libraries are needed

## Suggested Tools

`gdb`, `objdump`, `ltrace`, `strace`, Ghidra, or any disassembler you prefer.

Good luck, and long live the Republic!

