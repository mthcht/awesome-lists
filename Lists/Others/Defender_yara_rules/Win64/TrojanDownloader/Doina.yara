rule TrojanDownloader_Win64_Doina_ARAX_2147961295_0
{
    meta:
        author = "defender2yara"
        detection_name = "TrojanDownloader:Win64/Doina.ARAX!MTB"
        threat_id = "2147961295"
        type = "TrojanDownloader"
        platform = "Win64: Windows 64-bit platform"
        family = "Doina"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "\\svchost_helper.exe" ascii //weight: 2
        $x_2_2 = "-DisableRealtimeMonitoring" ascii //weight: 2
        $x_2_3 = "update.exe" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule TrojanDownloader_Win64_Doina_2147985771_0
{
    meta:
        author = "defender2yara"
        detection_name = "TrojanDownloader:Win64/Doina!atmn"
        threat_id = "2147985771"
        type = "TrojanDownloader"
        platform = "Win64: Windows 64-bit platform"
        family = "Doina"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "DeviceSyncLoader.exe" ascii //weight: 3
        $x_3_2 = "launcher: decrypted payload is not a PE" ascii //weight: 3
        $x_3_3 = "launcher: PowerShell ok (" ascii //weight: 3
        $x_1_4 = "launcher: UAC prompt launched " ascii //weight: 1
        $x_1_5 = "PowerShell RunAs spawn failed" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((3 of ($x_3_*) and 1 of ($x_1_*))) or
            (all of ($x*))
        )
}

