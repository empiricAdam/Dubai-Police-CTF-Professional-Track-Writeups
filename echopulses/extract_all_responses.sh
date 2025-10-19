#!/bin/bash

echo "Extracting ALL webshell responses and searching for flag..."

# Extract all HTTP responses to 401.aspx POST requests
tshark -r WebServer.pcap -Y "http.response && http.request.uri contains \"401.aspx\"" \
    -T fields -e frame.number -e http.file_data 2>/dev/null | \
while read frame_num hex_data; do
    if [ ! -z "$hex_data" ]; then
        # Convert hex to ascii
        response_data=$(echo "$hex_data" | xxd -r -p 2>/dev/null)

        # Decode response
        output=$(python3 decode_webshell.py response "$response_data" 2>/dev/null)

        # Check if output contains "flag"
        if echo "$output" | grep -i "flag" > /dev/null 2>&1; then
            echo "=== FRAME $frame_num - CONTAINS FLAG ==="
            echo "$output"
            echo ""
        fi
    fi
done > responses_with_flag.txt

cat responses_with_flag.txt
