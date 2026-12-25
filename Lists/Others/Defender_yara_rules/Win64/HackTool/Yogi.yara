rule HackTool_Win64_Yogi_2147985010_0
{
    meta:
        author = "defender2yara"
        detection_name = "HackTool:Win64/Yogi!atmn"
        threat_id = "2147985010"
        type = "HackTool"
        platform = "Win64: Windows 64-bit platform"
        family = "Yogi"
        severity = "High"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "raven-manager-system/Raven/client" ascii //weight: 3
        $x_3_2 = "Local\\RavenManagerSystemClient-" ascii //weight: 3
        $x_3_3 = "browser.cookies" ascii //weight: 3
        $x_3_4 = "clipboard.watch" ascii //weight: 3
        $x_3_5 = ".telegram-merged" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (3 of ($x*))
}

rule HackTool_Win64_Yogi_2147985010_1
{
    meta:
        author = "defender2yara"
        detection_name = "HackTool:Win64/Yogi!atmn"
        threat_id = "2147985010"
        type = "HackTool"
        platform = "Win64: Windows 64-bit platform"
        family = "Yogi"
        severity = "High"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "/loaderr32/Loader/pulseog.dll" wide //weight: 3
        $x_3_2 = "pulseog.dll" wide //weight: 3
        $x_3_3 = "HD-Player.exe" wide //weight: 3
        $x_1_4 = "WriteProcessMemory" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((2 of ($x_3_*) and 1 of ($x_1_*))) or
            ((3 of ($x_3_*))) or
            (all of ($x*))
        )
}

