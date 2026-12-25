rule HackTool_Win64_GameHack_2147985347_0
{
    meta:
        author = "defender2yara"
        detection_name = "HackTool:Win64/GameHack!atmn"
        threat_id = "2147985347"
        type = "HackTool"
        platform = "Win64: Windows 64-bit platform"
        family = "GameHack"
        severity = "High"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "[CampForestGreenFullDll] " ascii //weight: 3
        $x_3_2 = "Reader and internal ImGui ESP starting" ascii //weight: 3
        $x_1_3 = "WriteProcessMemory" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule HackTool_Win64_GameHack_2147985347_1
{
    meta:
        author = "defender2yara"
        detection_name = "HackTool:Win64/GameHack!atmn"
        threat_id = "2147985347"
        type = "HackTool"
        platform = "Win64: Windows 64-bit platform"
        family = "GameHack"
        severity = "High"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "Injection: writing DLL path to game process." wide //weight: 3
        $x_3_2 = "Injection: creating remote thread." wide //weight: 3
        $x_3_3 = "Missing CampForestGreen.dll. Extract the full ZIP and keep the DLL beside the EXE." ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

