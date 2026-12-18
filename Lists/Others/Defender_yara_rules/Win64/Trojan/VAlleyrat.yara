rule Trojan_Win64_VAlleyrat_YBM_2147984728_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/VAlleyrat.YBM!MTB"
        threat_id = "2147984728"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "VAlleyrat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {8a 55 ff 8d 04 31 30 10 41 8b 15 ?? ?? ?? ?? 3b ca 72 ed}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

