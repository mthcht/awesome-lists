rule Trojan_Win32_DllSideLoad_GZ_2147985186_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/DllSideLoad.GZ!MTB"
        threat_id = "2147985186"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "DllSideLoad"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "-tags=dllsideload" ascii //weight: 1
        $x_1_2 = "-buildmode=c-shared" ascii //weight: 1
        $x_1_3 = "-trimpath=true" ascii //weight: 1
        $x_1_4 = "loader_obf.pdb" ascii //weight: 1
        $x_1_5 = "LLD PDB." ascii //weight: 1
        $x_1_6 = "SetProcessPriorityBoost" ascii //weight: 1
        $x_1_7 = "loader_obf.dll" ascii //weight: 1
        $x_1_8 = "main.GetFileVersionInfoSizeW" ascii //weight: 1
        $x_1_9 = "main.VerQueryValueA" ascii //weight: 1
        $x_1_10 = "main.GetFileVersionInfoExA" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

