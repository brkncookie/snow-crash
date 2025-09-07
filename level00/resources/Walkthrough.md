Upon investigating the filesystem, i was surprised that my current user doesn't have write access to even his own home directory:

```bash
level00@SnowCrash:~$ ls -lad
dr-xr-x---+ 1 level00 level00 100 Mar  5  2016 .
``` 

Thus what i did next is search for world-writable and world-executable directories on the filesystem, i found nothing interesting to be honest, but that lead me to find directories that are owned by the `flag00` user:

```bash
level00@SnowCrash:~$ find / -user flag00 -exec ls -ld {} \; 2>/dev/null
----r--r-- 1 flag00 flag00 15 Mar  5  2016 /usr/sbin/john
----r--r-- 1 flag00 flag00 15 Mar  5  2016 /rofs/usr/sbin/john
```

What i found was interesting, usually `/usr/sbin` contain system binaries that are not owned by regular users, the `/usr/sbin/john`'s file permissions don't have the executable bits set, so it indicates that it is not intended for us to execute it, which tells this might be a regular text file, which turns out to be true.

```bash
level00@SnowCrash:~$ stat /usr/sbin/john && echo -e "\n`file /usr/sbin/john`\n" && cat /usr/sbin/john
  File: `/usr/sbin/john`
  Size: 15              Blocks: 8          IO Block: 4096   regular file
Device: 10h/16d Inode: 12386       Links: 1
Access: (0044/----r--r--)  Uid: ( 3000/  flag00)   Gid: ( 3000/  flag00)
Access: 2016-03-05 14:30:05.000000000 +0100
Modify: 2016-03-05 14:30:05.000000000 +0100
Change: 2025-08-13 07:37:00.510629814 +0200
 Birth: -

/usr/sbin/john: ASCII text

cdiiddwpgswtgt
```

I used the content of the file to login to user `flag00`, that didn't work so immediately i went and tried every possible `rot` encoding mechanism and found `rot-11` to do the trick.

```bash
level00@SnowCrash:~$ su flag00
Password:
Don't forget to launch getflag !
flag00@SnowCrash:~$ getflag
Check flag.Here is your token : x24ti5gi3x0ol2eh4esiuxias
```

Here is a [blogpost](https://blog.g0tmi1k.com/2011/08/basic-linux-privilege-escalation/) i read while solving this level.