Upon initial discovery, i found out that `/etc/passwd` contains a user entry with a hashed password set.

```shell
level01@SnowCrash:~$ grep flag01 /etc/passwd
flag01:42hDRfypTqqnw:3001:3001::/home/flag/flag01:/bin/bash
```

Usually `/etc/passwd` doesn't contain hashed passwords for users, that is the job of `/etc/shadow` file which is not world-readable by default, but in this case `/etc/passwd` contains a hashed password for a user, when the system needs to verify the validity of a password, `/etc/passwd` takes priority over `/etc/shadow`

And upon further investigation i found out that the hashed password is using the [`crypt`](https://linux.die.net/man/3/crypt) standard unix hashing algorithm, the 2 first characters are the salt used and we can mimic this behavior using the `openssl` command:

```bash
level01@SnowCrash:~$ openssl passwd -crypt -salt 42 hello
42ovuGvK9a0xo
```

I could have chosen to write a simple bash script that reads from a worldlist and uses the above command to compare if the entry in the worldlist has the same hash as the one we're trying to crack, but i chose to go with `johntheripper`  cracking tool:

```bash
[user@node3 ~]$ cat creds.txt
flag01:42hDRfypTqqnw
[user@node3 ~]$ john -format=crypt creds.txt
Created directory: /home/user/.john
Loaded 1 password hash (crypt, generic crypt(3) [?/64])
Will run 2 OpenMP threads
Press 'q' or Ctrl-C to abort, almost any other key for status
abcdefg          (flag01)
1g 0:00:00:00 100% 2/3 100.0g/s 167400p/s 167400c/s 167400C/s sniper..bigben
Use the "--show" option to display all of the cracked passwords reliably
Session completed
```

The cracked password is: `abcdefg`

```bash
level01@SnowCrash:~$ su flag01
Password:
Don't forget to launch getflag !
flag01@SnowCrash:~$ getflag
Check flag.Here is your token : f2av5il02puano7naaf6adaaf
```

Here are some articles i read while solving this level:

- [article 1](https://tbhaxor.com/exploiting-file-permissions-misconfigurations/)
- [article 2](https://labex.io/tutorials/explore-privilege-escalation-via-etc-passwd-file-in-nmap-416141)
- [article 3](https://www.elastic.co/guide/en/security/8.18/suspicious-passwd-file-event-action.html#_rule_query_1171)