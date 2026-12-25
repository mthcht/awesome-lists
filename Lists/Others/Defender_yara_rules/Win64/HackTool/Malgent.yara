rule HackTool_Win64_Malgent_2147985006_0
{
    meta:
        author = "defender2yara"
        detection_name = "HackTool:Win64/Malgent!atmn"
        threat_id = "2147985006"
        type = "HackTool"
        platform = "Win64: Windows 64-bit platform"
        family = "Malgent"
        severity = "High"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "RobRunAIO.ini" wide //weight: 3
        $x_3_2 = "Global\\RobRunAIO" wide //weight: 3
        $x_3_3 = "vulnerable driver: open \\\\.\\Nal failed" wide //weight: 3
        $x_3_4 = "kernel-mode.sys is missing" wide //weight: 3
    condition:
        (filesize < 20MB) and
        (3 of ($x*))
}

rule HackTool_Win64_Malgent_2147985006_1
{
    meta:
        author = "defender2yara"
        detection_name = "HackTool:Win64/Malgent!atmn"
        threat_id = "2147985006"
        type = "HackTool"
        platform = "Win64: Windows 64-bit platform"
        family = "Malgent"
        severity = "High"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "LAB_SUMATRA_HOLLOW_SETTLE_MS" ascii //weight: 3
        $x_3_2 = "LAB_BYOVD_BEFORE_HOLLOW_MS" ascii //weight: 3
        $x_3_3 = "coaja-host-only" ascii //weight: 3
        $x_3_4 = "CACHE_PANEL.IDX" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule HackTool_Win64_Malgent_2147985006_2
{
    meta:
        author = "defender2yara"
        detection_name = "HackTool:Win64/Malgent!atmn"
        threat_id = "2147985006"
        type = "HackTool"
        platform = "Win64: Windows 64-bit platform"
        family = "Malgent"
        severity = "High"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "Direct Syscall-Based Reflective Hollowing" ascii //weight: 3
        $x_3_2 = "by @xaitax" ascii //weight: 3
        $x_3_3 = "Awaiting payload connection" ascii //weight: 3
        $x_3_4 = "Creating remote thread via syscall" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule HackTool_Win64_Malgent_2147985006_3
{
    meta:
        author = "defender2yara"
        detection_name = "HackTool:Win64/Malgent!atmn"
        threat_id = "2147985006"
        type = "HackTool"
        platform = "Win64: Windows 64-bit platform"
        family = "Malgent"
        severity = "High"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "Skipping MAC spoof (not collected by this AC per VM analysis)." ascii //weight: 3
        $x_3_2 = "%s\\wmi_hook.dll" ascii //weight: 3
        $x_3_3 = "centerac.exe" ascii //weight: 3
        $x_3_4 = "CRITICAL: Injection failed, resuming anyway." ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule HackTool_Win64_Malgent_2147985006_4
{
    meta:
        author = "defender2yara"
        detection_name = "HackTool:Win64/Malgent!atmn"
        threat_id = "2147985006"
        type = "HackTool"
        platform = "Win64: Windows 64-bit platform"
        family = "Malgent"
        severity = "High"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "Mapping driver into NonPagedPoolExecute; Null.sys stays unchanged" ascii //weight: 3
        $x_3_2 = "MmUnloadedDrivers trace prevented (LDR + DriverName wiped)" ascii //weight: 3
        $x_2_3 = "Driver3 Loader" ascii //weight: 2
        $x_2_4 = "Usage: loader.exe <vulnerable-driver.sys> --handoff-file <request.txt>" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

