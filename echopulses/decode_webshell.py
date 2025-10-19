#!/usr/bin/env python3
import base64
import sys

def xor_decrypt(data, key):
    """XOR decrypt data with key"""
    result = []
    for i in range(len(data)):
        result.append(chr(ord(data[i]) ^ ord(key[i % len(key)])))
    return ''.join(result)

def decode_command(encoded_data):
    """Decode command from webshell data parameter"""
    try:
        # Base64 decode
        decoded = base64.b64decode(encoded_data).decode('utf-8')
        # XOR with "zxc!"
        command = xor_decrypt(decoded, "zxc!")
        return command
    except Exception as e:
        return f"[ERROR decoding: {e}]"

def decode_response(encoded_response):
    """Decode response from webshell"""
    try:
        # Base64 decode
        decoded_bytes = base64.b64decode(encoded_response)
        # Reverse bytes
        reversed_bytes = bytes(reversed(decoded_bytes))
        # Convert to string
        reversed_str = reversed_bytes.decode('utf-8', errors='ignore')
        # XOR with "5eCuR3"
        output = xor_decrypt(reversed_str, "5eCuR3")
        return output
    except Exception as e:
        return f"[ERROR decoding: {e}]"

if __name__ == "__main__":
    if len(sys.argv) < 3:
        print("Usage: decode_webshell.py <command|response> <encoded_data>")
        sys.exit(1)

    mode = sys.argv[1]
    data = sys.argv[2]

    if mode == "command":
        print(decode_command(data))
    elif mode == "response":
        print(decode_response(data))
    else:
        print("Invalid mode. Use 'command' or 'response'")
