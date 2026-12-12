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

rule Trojan_Win32_PoisonPlug_AU_2147984079_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/PoisonPlug.AU!MTB"
        threat_id = "2147984079"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "PoisonPlug"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "wireshark.exe;procexp.exe;vmtoolsd.exe;procexp64.exe;procmon.exe;procmon64.exe" ascii //weight: 1
        $x_1_2 = "netmon.exe;tcpview.exe;MiniSniffer.exe;smsniff.ex" ascii //weight: 1
        $x_1_3 = "%s|%s|%s|%s|%s|%s|%s|%dx%d|%04x|%08X|%s|%s" ascii //weight: 1
        $x_1_4 = "DownUrlFile" ascii //weight: 1
        $x_1_5 = "DownRunUrlFile" ascii //weight: 1
        $x_1_6 = "RunUrlBinInMem" ascii //weight: 1
        $x_1_7 = "Mozilla/5.0 (Windows NT 6.1; WOW64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/54.0.2840.71 Safari/537.36" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

