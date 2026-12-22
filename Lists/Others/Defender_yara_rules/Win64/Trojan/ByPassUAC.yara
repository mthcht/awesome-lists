rule Trojan_Win64_ByPassUAC_ZX_2147984342_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/ByPassUAC.ZX!MTB"
        threat_id = "2147984342"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "ByPassUAC"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "main.getKey" ascii //weight: 1
        $x_1_2 = "main.isElevated" ascii //weight: 1
        $x_1_3 = "main.getPrivilege" ascii //weight: 1
        $x_1_4 = "main.autoElevate" ascii //weight: 1
        $x_1_5 = "main.sendFrame" ascii //weight: 1
        $x_1_6 = "main.cmdExec" ascii //weight: 1
        $x_1_7 = "main.handleDownload" ascii //weight: 1
        $x_1_8 = "main.handleUpload" ascii //weight: 1
        $x_2_9 = "main.getC2" ascii //weight: 2
        $x_1_10 = "main.persistAndClean" ascii //weight: 1
        $x_1_11 = "main.hideConsole" ascii //weight: 1
        $x_1_12 = "phantom" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_2_*) and 10 of ($x_1_*))) or
            (all of ($x*))
        )
}

