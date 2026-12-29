rule Trojan_Win64_SnowBaron_A_2147985492_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/SnowBaron.A"
        threat_id = "2147985492"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "SnowBaron"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "SPLIT" ascii //weight: 1
        $x_1_2 = {22 20 2d 77 20 22 25 25 7b 68 74 74 70 5f 63 6f 64 65 7d 22 20 2d 2d 6d 61 78 2d 74 69 6d 65 20 31 32 20 2d 58 20 50 4f 53 54 20 2d 48 20 22 43 6f 6e 74 65 6e 74 2d 54 79 70 65 3a 20 61 70 70 6c 69 63 61 74 69 6f 6e 2f 6a 73 6f 6e 22 20 2d 2d 64 61 74 61 2d 62 69 6e 61 72 79 20 40 22 00}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

