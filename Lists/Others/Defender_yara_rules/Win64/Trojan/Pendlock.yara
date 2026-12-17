rule Trojan_Win64_Pendlock_DA_2147984530_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Pendlock.DA!MTB"
        threat_id = "2147984530"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Pendlock"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {b3 a2 90 d9 c9 25 37 3e 74 5b 4b aa 89 f1 03 36 08 57 43 56 b3 a2 90 d9 c9 25 37 3e 74 15 01 27 1d 6f 6c 5a a8 88 bb fe d0 39 3b 15 6b 54 3e 01 27 1d 6f 6c 5a a8 88 bb fe d0 39 3b 15 6b 42 3e}  //weight: 10, accuracy: High
        $x_10_2 = {89 8e f4 18 88 0d 7d 1b 89 8e f4 1f 88 0c 7d 1b 89 8e f4 1e 88 0a 7d 1b 89 9f f4 1f 88 29 7d 1b 89 70 fc 1a 88 06 7d 1b 89 09 7d 1a 89 aa 7d 1b 89 09 7d 1b 89 03 7d 1b 89 9f f4 1b 88 08 7d 1b}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win64_Pendlock_DB_2147984531_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Pendlock.DB!MTB"
        threat_id = "2147984531"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Pendlock"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {89 d0 48 89 ce 48 8b 11 48 8b 49 10 49 89 d0 49 29 c8 4c 39 c0 77 07 48 83 c4 38 5f 5e c3 48 01 c1 72 5f 48 8d 04 12 48 39 c1 48 0f 47 c1 48 83 f8 09 bf 08 00 00 00 48 0f 43 f8 48 85 ff 79 19 48 8d 44 24 28 31 ff 48 89 38}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

