rule HackTool_Win64_PrintSpoofer_MX_2147957242_0
{
    meta:
        author = "defender2yara"
        detection_name = "HackTool:Win64/PrintSpoofer.MX!MTB"
        threat_id = "2147957242"
        type = "HackTool"
        platform = "Win64: Windows 64-bit platform"
        family = "PrintSpoofer"
        severity = "High"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "11"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "pipe\\%ws\\pipe\\spoolss" wide //weight: 5
        $x_5_2 = "SeImpersonatePrivilege" wide //weight: 5
        $x_1_3 = "WinSta0\\Default" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule HackTool_Win64_PrintSpoofer_2147985348_0
{
    meta:
        author = "defender2yara"
        detection_name = "HackTool:Win64/PrintSpoofer!atmn"
        threat_id = "2147985348"
        type = "HackTool"
        platform = "Win64: Windows 64-bit platform"
        family = "PrintSpoofer"
        severity = "High"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "12"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "Usage: PrintSpoofer2.exe <cmd>" wide //weight: 3
        $x_3_2 = "Spooler did not connect in 25s" wide //weight: 3
        $x_3_3 = "SYSTEM token ready" wide //weight: 3
        $x_3_4 = "RpcRemoteFFPCNE rc=" wide //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

