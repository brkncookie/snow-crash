Logging in and listing the files, we see a `SUID`'d executable named `level09` owned by `flag09` user and a file named `token`.

```bash
level09@SnowCrash:~$ ls -lh
total 12K
-rwsr-sr-x 1 flag09 level09 7.5K Mar  5  2016 level09
----r--r-- 1 flag09 level09   26 Mar  5  2016 token
level09@SnowCrash:~$ cat token 
f4kmm6p|=pnDBDu{
level09@SnowCrash:~$ cat -e token
f4kmm6p|=M-^B^?pM-^BnM-^CM-^BDBM-^CDu{^?M-^LM-^I$
level09@SnowCrash:~$ file level09 
level09: setuid setgid ELF 32-bit LSB executable, Intel 80386, version 1 (SYSV), dynamically linked (uses shared libs), for GNU/Linux 2.6.24, BuildID[sha1]=0x0e1c5a0dfb537112250e1c78d5afec3104abb143, not stripped
level09@SnowCrash:~$ ./level09 
You need to provied only one arg.
level09@SnowCrash:~$ ./level09 abcdef
acegik
```

We can observe that the `token` file contains a what looks like an encoded string and for the executable, when executing it, it expects a string to run some kind of encoding on it and print it out.

From the above observation, this might be a hint that the `token` file contains an encoded string as a result of running the executable on a string, thus what we need to do next is to decompile the executable and reverse engineer how it encodes the string to write a decoder to decode `token` content.

Decompiling the main function:

```c

// WARNING: Variable defined which should be unmapped: oflag
// WARNING: Variable defined which should be unmapped: nitems
// WARNING: Variable defined which should be unmapped: var_ch

int32_t main(size_t argc, char **argv)
{
    char cVar1;
    bool bVar2;
    int32_t iVar3;
    size_t arg_ch;
    uint32_t uVar4;
    char *pcVar5;
    int32_t in_GS_OFFSET;
    uint8_t uVar6;
    char *oflag;
    size_t nitems;
    FILE *stream;
    int32_t var_124h;
    int32_t var_120h;
    int c;
    size_t var_118h;
    size_t var_114h;
    int32_t var_110h;
    int32_t iStack_14;
    int32_t canary;
    int32_t var_ch;
    
    uVar6 = 0;
    iStack_14 = *(int32_t *)(in_GS_OFFSET + 0x14);
    bVar2 = false;
    var_120h = -1;
    iVar3 = ptrace(0, 0, 1, 0);
    if (iVar3 < 0) {
        puts("You should not reverse this");
        iVar3 = 1;
    } else {
        iVar3 = getenv("LD_PRELOAD");
        if (iVar3 == 0) {
            iVar3 = open("/etc/ld.so.preload", 0);
            if (iVar3 < 1) {
                arg_ch = syscall_open(0x8048bd1, 0);
                if (arg_ch == 0xffffffff) {
                    fwrite("/proc/self/maps is unaccessible, probably a LD_PRELOAD attempt exit..\n", 1, 0x46, _stderr);
                    iVar3 = 1;
                } else {
                    do {
                        do {
                            while( true ) {
                                iVar3 = syscall_gets((int32_t)&var_114h, (char *)0x100, arg_ch);
                                if (iVar3 == 0) goto code_r0x08048a77;
                                iVar3 = isLib((int32_t)&var_114h, "libc");
                                if (iVar3 == 0) break;
                                bVar2 = true;
                            }
                        } while (!bVar2);
                        iVar3 = isLib((int32_t)&var_114h, (char *)data.08048c30);
                        if (iVar3 != 0) {
                            if (argc == 2) goto code_r0x08048996;
                            iVar3 = fwrite("You need to provied only one arg.\n", 1, 0x22, _stderr);
                            goto code_r0x08048a77;
                        }
                        iVar3 = afterSubstr((int32_t)&var_114h, "00000000 00:00 0");
                    } while (iVar3 != 0);
                    iVar3 = fwrite("LD_PRELOAD detected through memory maps exit ..\n", 1, 0x30, _stderr);
                }
            } else {
                fwrite("Injection Linked lib detected exit..\n", 1, 0x25, _stderr);
                iVar3 = 1;
            }
        } else {
            fwrite("Injection Linked lib detected exit..\n", 1, 0x25, _stderr);
            iVar3 = 1;
        }
    }
code_r0x08048a77:
    if (iStack_14 != *(int32_t *)(in_GS_OFFSET + 0x14)) {
        iVar3 = __stack_chk_fail();
    }
    return iVar3;
code_r0x08048996:
    var_120h = var_120h + 1;
    uVar4 = 0xffffffff;
    pcVar5 = argv[1];
    do {
        if (uVar4 == 0) break;
        uVar4 = uVar4 - 1;
        cVar1 = *pcVar5;
        pcVar5 = pcVar5 + (uint32_t)uVar6 * -2 + 1;
    } while (cVar1 != '\0');
    if (~uVar4 - 1 <= (uint32_t)var_120h) goto code_r0x080489ca;
    putchar(argv[1][var_120h] + var_120h);
    goto code_r0x08048996;
code_r0x080489ca:
    iVar3 = fputc(10, _stdout);
    goto code_r0x08048a77;
}
```

This is a lot of code to consider, but after analyzing it, I figured out that most of this code has nothing to do with string encoding and most of the code is to implement Anti-Debugging and prevent shared libraries hijacking, i suspect it also reads its own process memory to analyze its sanity, not sure though.

Anyhow i tried to focus on the piece of code that was responsible for encoding and i found out this:

This piece of code gets called After checking we have the correct number of arguments:

```c 
 if (argc == 2) goto code_r0x08048996;
                            iVar3 = fwrite("You need to provied only one arg.\n", 1, 0x22, _stderr);
```

```c
code_r0x08048996:
    var_120h = var_120h + 1;
    uVar4 = 0xffffffff;
    pcVar5 = argv[1];
    do {
        if (uVar4 == 0) break;
        uVar4 = uVar4 - 1;
        cVar1 = *pcVar5;
        pcVar5 = pcVar5 + (uint32_t)uVar6 * -2 + 1;
    } while (cVar1 != '\0');
    if (~uVar4 - 1 <= (uint32_t)var_120h) goto code_r0x080489ca;
    putchar(argv[1][var_120h] + var_120h);
    goto code_r0x08048996;
```

It iterates over each character of the argument and performs:  
- `putchar(argv[1][var_120h] + var_120h);`
This means for each character at index `i`, it outputs `argv[1][i] + i`.

It takes a string as input and outputs a decoded string where each character is incremented by its index, In this case, the operation is:  
- `output[i] = input[i] + i`

So, to reverse it (to decode), we would do:  
- `input[i] = output[i] - i`
###  AKA
The binary expects one argument. It will encode that argument by adding the index to each character. For example:  
```
./level09 "abc"  
output: a + 0, b + 1, c + 2 -> a, c, e
reverse/decode: a - 0, c - 1, e - 2 -> a, b, c
```

Now we know how it encodes, we can use a simple decoder in python:

```python
f = open('token', 'rb')
token_bytes = f.read()
f.close()

decoded_chars = []
for i in range(len(token_bytes)):
    current_byte = ord(token_bytes[i])
	#negative results can happen but we only want unsigned integers 
    decoded_value = current_byte - i 
	#so check if value is negative, if true we need to wrap it  
    if decoded_value < 0: 
        decoded_value += 256
    decoded_char = chr(decoded_value)
    decoded_chars.append(decoded_char)

password = ''.join(decoded_chars)
print password
```


```
level09@SnowCrash:~$ cat -e token
f4kmm6p|=M-^B^?pM-^BnM-^CM-^BDBM-^CDu{^?M-^LM-^I$
level09@SnowCrash:~$ python /tmp/script.py
f3iji1ju5yuevaus41q1afiuq�
level09@SnowCrash:~$ su flag09
Password:
Don't forget to launch getflag !
flag09@SnowCrash:~$ getflag
Check flag.Here is your token : s5cAJpM8ev6XHw998pRWG728z
```
