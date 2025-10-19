#!/bin/bash

echo "Extracting webshell responses..."

# Extract all HTTP responses to 401.aspx POST requests
tshark -r WebServer.pcap -Y "http.response && http.request.uri contains \"401.aspx\"" \
    -T fields -e frame.number -e http.file_data 2>/dev/null | head -20 | \
while read frame_num hex_data; do
    # Convert hex to ascii
    response_data=$(echo "$hex_data" | xxd -r -p 2>/dev/null)

    if [ ! -z "$response_data" ]; then
        # Decode response
        output=$(python3 decode_webshell.py response "$response_data" 2>/dev/null)

        echo "=== Frame $frame_num ==="
        echo "$output"
        echo ""
    fi
done
