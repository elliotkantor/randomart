# Randomart (Drunken Bishop Algorithm)
A pure-Rust recreation of the randomart C implementation from OpenSSH. 

## Features
- Output exactly mirrors the OpenSSH implementation
- Hexadecimal string to bytes parsing, with limited coercion (strips out `:` characters)
- Configurable field sizes beyond the default 9x17 
- Optional border with configurable text
- Allows arbitrary bytes input, if that's something you want
- Uses correct "slide against walls" behavior 

## Sample output
```
+---[RSA 2048]----+
|        .        |
|       + .       |
|      . B .      |
|     o * +       |
|    X * S        |
|   + O o . .     |
|    .   E . o    |
|       . . o     |
|        . .      |
+-----------------+
```