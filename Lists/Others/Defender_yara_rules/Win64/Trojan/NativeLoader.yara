rule Trojan_Win64_NativeLoader_IQ_2147983118_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/NativeLoader.IQ!MTB"
        threat_id = "2147983118"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "NativeLoader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {89 c1 83 e1 03 8a 4c 0c 74 30 0c 06 48 ff c0 48 39 c7 75}  //weight: 5, accuracy: High
        $x_5_2 = {89 c1 44 89 fa 45 31 c0 46 8a 8c 04 80 00 00 00 46 8d 14 02 47 30 0c 16 49 ff c0 4c 39 c1 75}  //weight: 5, accuracy: High
        $x_1_3 = "Global\\NativeLoaderElevated" ascii //weight: 1
        $x_1_4 = "Adding Windows Defender exclusion" ascii //weight: 1
        $x_1_5 = "AmsiBypass" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_5_*) and 3 of ($x_1_*))) or
            ((2 of ($x_5_*))) or
            (all of ($x*))
        )
}

