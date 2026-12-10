rule Trojan_Win32_PoisonPlug_AP_2147983969_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/PoisonPlug.AP!MTB"
        threat_id = "2147983969"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "PoisonPlug"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Rundll32.exe \"%s\", DisPlay 64" ascii //weight: 1
        $x_1_2 = "tcpview.exe" ascii //weight: 1
        $x_1_3 = "nuR\\noisreVtnerruC\\swodniW\\tfosorciM\\erawtfoS" ascii //weight: 1
        $x_1_4 = "ecnOnuR\\noisreVtnerruC\\swodniW\\tfosorciM\\erawtfoS" ascii //weight: 1
        $x_1_5 = "AxEeulaVteSgeR" ascii //weight: 1
        $x_1_6 = "%04d-%02d-%02d_%02d-%02d-%02d.dmp" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

