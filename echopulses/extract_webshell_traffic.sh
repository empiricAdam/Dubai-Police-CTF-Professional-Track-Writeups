#!/bin/bash

# Extract all webshell POST requests and responses
echo "Extracting webshell traffic..."

# Get all POST requests to 401.aspx
tshark -r WebServer.pcap -Y "http.request.method == POST && http.request.uri contains \"401.aspx\"" \
    -T fields -e frame.number -e http.file_data 2>/dev/null | \
while read frame_num hex_data; do
    # Convert hex to ascii
    post_data=$(echo "$hex_data" | xxd -r -p)

    # Extract data parameter
    data_param=$(echo "$post_data" | grep -oP 'data=\K[^&]*' | head -1)

    if [ ! -z "$data_param" ]; then
        # URL decode
        data_decoded=$(printf '%b' "${data_param//%/\\x}")

        # Decode command
        command=$(python3 decode_webshell.py command "$data_decoded" 2>/dev/null)

        echo "Frame $frame_num: $command"
    fi
done > webshell_commands.txt

echo "Commands extracted to webshell_commands.txt"
wc -l webshell_commands.txt
