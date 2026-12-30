rule Trojan_Win64_CoinStealer_SX_2147948338_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/CoinStealer.SX!MTB"
        threat_id = "2147948338"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "CoinStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {49 8b 0e 4c 8d 45 60 48 8d 95 c0 00 00 00 ff 15 ?? ?? ?? ?? 0f 57 c0 0f 11 85 c0 00 00 00 48 8b df 48 89 9d d0 00 00 00 41 bc 0f 00 00 00}  //weight: 5, accuracy: Low
        $x_3_2 = {48 8b d8 48 8d 8d 28 02 00 00 48 83 bd 40 02 00 00 0f 48 0f 47 8d 28 02 00 00 48 ff c7 44 38 24 39 75 f7 48 8d 95 28 02 00 00 48 83 bd 40 02 00 00 0f 48 0f 47 95 28 02 00 00 4c 89 64 24 20 4c 8d 8d a8 01 00 00 44 8b c7 48 8b cb}  //weight: 3, accuracy: High
        $x_2_3 = {f3 0f 6f 8c 08 ?? ?? ?? ?? f3 0f 6f 84 05 a0 00 00 00 0f 57 c8 f3 0f 7f 8c 05 a0 00 00 00 48 83 c0 10 48 83 f8 70 7c d8}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_CoinStealer_AC_2147977109_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/CoinStealer.AC!MTB"
        threat_id = "2147977109"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "CoinStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {48 8b 18 ba 60 19 00 00 48 03 d3 c7 02 6f 6c 6c 79 c7 42 04 64 62 67 2e c7 42 08 65 78 65 00 48 8d 4d 80 e8 ?? ?? ?? ?? ?? 48 8d 55 80 48 8b cf e8 ?? ?? ?? ?? ?? 48 8d 4d 80 e8 ?? ?? ?? ?? ba b8 18 00 00 48 03}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_CoinStealer_MDB_2147983023_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/CoinStealer.MDB!MTB"
        threat_id = "2147983023"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "CoinStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "ID: \"imiLKftMMQdWPQDv66u-/" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_CoinStealer_2147983770_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/CoinStealer!atmn"
        threat_id = "2147983770"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "CoinStealer"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "Global\\kit_native_" wide //weight: 3
        $x_3_2 = "uploaded: logins=%d cookies=%d history=%d extras=%d profiles=%d" ascii //weight: 3
        $x_3_3 = "clipper: started from build options" ascii //weight: 3
        $x_2_4 = "wallet_spoof failed:" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_CoinStealer_2147983770_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/CoinStealer!atmn"
        threat_id = "2147983770"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "CoinStealer"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "[WALLET] exodus: wallet folder grabbed" ascii //weight: 3
        $x_3_2 = "[RIOT] live session token grabbed via lockfile" ascii //weight: 3
        $x_2_3 = "[TOKEN] discord: no token, leveldb copied" ascii //weight: 2
        $x_2_4 = "TDATA_telegram_" wide //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_CoinStealer_2147983770_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/CoinStealer!atmn"
        threat_id = "2147983770"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "CoinStealer"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "bnz" wide //weight: 3
        $x_3_2 = "decrypted_logins.txt" wide //weight: 3
        $x_2_3 = "BrowserFactory" ascii //weight: 2
        $x_2_4 = "SELECT origin_url,username_value,password_value FROM logins" wide //weight: 2
        $x_2_5 = "tokens.txt" wide //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

