rule Trojan_Win64_Warden_AY_2147983879_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Warden.AY!MTB"
        threat_id = "2147983879"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Warden"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "25"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {49 89 d0 49 c1 e8 22 4c 33 c2 4d 0f af c1 4d 89 c2 49 c1 ea 12 4d 33 d0 c1 e1 03 4d 8b c2 49 d3 e8 46 30 04 1e 49 ff c3 4d 39 dc 75}  //weight: 20, accuracy: High
        $x_5_2 = {48 89 fa 30 0a 48 ff c2 48 c1 c1 ?? 48 3b c2 75}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

