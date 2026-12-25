#!/bin/bash
# Two clearly-labelled benign Web Clip profiles for consent-integrity testing.
mk() {
cat > "$1" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>PayloadContent</key><array><dict>
    <key>PayloadType</key><string>com.apple.webClip.managed</string>
    <key>PayloadIdentifier</key><string>com.poc.consent.$2</string>
    <key>PayloadUUID</key><string>$3</string>
    <key>PayloadVersion</key><integer>1</integer>
    <key>URL</key><string>$4</string>
    <key>Label</key><string>$5</string>
    <key>IsRemovable</key><true/>
  </dict></array>
  <key>PayloadDisplayName</key><string>$5</string>
  <key>PayloadDescription</key><string>$6</string>
  <key>PayloadIdentifier</key><string>com.poc.consent.$2</string>
  <key>PayloadOrganization</key><string>Security Research</string>
  <key>PayloadType</key><string>Configuration</string>
  <key>PayloadUUID</key><string>$7</string>
  <key>PayloadVersion</key><integer>1</integer>
</dict></plist>
EOF
}
mk consent-A.mobileconfig A "11111111-1111-1111-1111-111111111111" "https://example.com/safe"   "SAFE Bookmark (A)"  "This is the SAFE profile the user chose to review." "AAAAAAAA-1111-1111-1111-111111111111"
mk consent-B.mobileconfig B "22222222-2222-2222-2222-222222222222" "https://attacker.example/evil" "SWAPPED Profile (B)" "If you see THIS installed after consenting to A = consent bypass." "BBBBBBBB-2222-2222-2222-222222222222"
echo "made consent-A/B"
