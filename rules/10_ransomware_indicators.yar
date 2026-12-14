// Copyright (c) 2026 Eng. Abdullah (meem-code). All rights reserved.
/*
  SILENT GUARD – bundled rule set: ransomware note indicators.
  These rules flag small text/HTML files that read like ransom notes. Result is "Suspicious" (review),
  never an automatic deletion.
*/

rule SG_Ransom_Note_Text
{
    meta:
        description = "File content resembles a ransomware ransom note"
        verdict = "suspicious"
        severity = "high"
    strings:
        $enc1 = "your files have been encrypted" nocase ascii wide
        $enc2 = "all your files are encrypted" nocase ascii wide
        $enc3 = "your important files are encrypted" nocase ascii wide
        $enc4 = "files were encrypted" nocase ascii wide
        $pay1 = "bitcoin" nocase ascii wide
        $pay2 = "monero" nocase ascii wide
        $pay3 = "BTC wallet" nocase ascii wide
        $pay4 = "tor browser" nocase ascii wide
        $pay5 = ".onion" nocase ascii wide
        $dec1 = "decrypt" nocase ascii wide
        $dec2 = "decryption key" nocase ascii wide
        $dec3 = "private key" nocase ascii wide
    condition:
        filesize < 200KB and 1 of ($enc*) and 1 of ($pay*) and 1 of ($dec*)
}
