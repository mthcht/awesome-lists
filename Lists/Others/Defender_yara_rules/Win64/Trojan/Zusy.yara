rule Trojan_Win64_Zusy_RB_2147840019_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.RB!MTB"
        threat_id = "2147840019"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {49 8b c9 66 90 8d 41 a5 30 04 0a 48 ff c1 48 83 f9 0c 72 f1 c6 42 0d 00}  //weight: 1, accuracy: High
        $x_1_2 = "poofer_update.pdb" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_RK_2147842776_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.RK!MTB"
        threat_id = "2147842776"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "avtest\\projects\\RedTeam\\c2implant\\implant" ascii //weight: 1
        $x_1_2 = "yarttdn.de" ascii //weight: 1
        $x_1_3 = "C:\\ProgramData\\tnalpmi.exe" ascii //weight: 1
        $x_1_4 = "A Zee Too Im-Plant" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_BV_2147845936_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.BV!MTB"
        threat_id = "2147845936"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "Popsegkfwoieswgjiwoehgioerj" ascii //weight: 2
        $x_2_2 = "Vrheroigjw4oiughjser" ascii //weight: 2
        $x_2_3 = "CreateMutexW" ascii //weight: 2
        $x_1_4 = "WaitForSingleObject" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_BW_2147845937_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.BW!MTB"
        threat_id = "2147845937"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "UisgoseioijegioweAosjeghioesjh" ascii //weight: 2
        $x_2_2 = "YioprgoipwrQoogjisejgies" ascii //weight: 2
        $x_2_3 = "kflgskrgopseopihsejhij" ascii //weight: 2
        $x_1_4 = "WaitForSingleObject" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_EK_2147853092_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.EK!MTB"
        threat_id = "2147853092"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Game Repack Install" wide //weight: 1
        $x_1_2 = {2e 74 68 65 6d 69 64 61 00 c0 76 00 00 60 15 00 00 00 00 00 00 b2 0c}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_RG_2147889353_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.RG!MTB"
        threat_id = "2147889353"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {48 89 c7 48 89 5c 24 30 c7 44 24 28 e8 03 00 00 c7 44 24 20 02 00 00 00 48 89 c1 ba 0a 04 00 00 45 31 c0 45 31 c9 ff 15 73 c2 45 00 48 81 7d e0 0a 04 00 00 75 2b c7 85 20 02 00 00 00 00 00 00 48 8d 95 20 02 00 00 48 89 f9 ff 15 d7 c1 45 00}  //weight: 1, accuracy: High
        $x_1_2 = "E:\\Projects\\multiloader\\bin\\Release\\inj.pdb" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_YAB_2147896915_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.YAB!MTB"
        threat_id = "2147896915"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {48 c1 e0 02 48 2b c8 49 0f af cf 8a 44 0d ?? 43 32 04 0a 41 88 01 49 ff c1 41}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_YAB_2147896915_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.YAB!MTB"
        threat_id = "2147896915"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {0f af c2 41 8b d1 c1 ea 10 89 05 7f 04 04 00 49 63 88 ?? ?? ?? ?? 49 8b 80 ?? ?? ?? ?? 88 14 01 41 8b d1 48 8b 05 5c 03 04 00 c1 ea 08 ff 80 88 00 00 00 48 8b 05 4c 03 04 00 48 63 88 88 00 00 00 48 8b 80 b0 00 00 00 88 14 01}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_AMBC_2147898998_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.AMBC!MTB"
        threat_id = "2147898998"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {8d 41 58 30 44 0d a8 48 ff c1 48 83 f9 ?? 72}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_AUZ_2147899195_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.AUZ!MTB"
        threat_id = "2147899195"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {48 8d 15 66 af 03 00 48 8b cb 48 89 05 14 30 14 00 ff 15 ?? ?? ?? ?? 48 8d 15 67 af 03 00 48 8b cb 48 89 05 05 30 14 00 ff 15 ?? ?? ?? ?? 48 8d 15 70 af 03 00 48 8b cb 48 89 05 f6 2f 14 00 ff 15 ?? ?? ?? ?? 48 8d 15 71 af 03 00}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_AUZ_2147899195_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.AUZ!MTB"
        threat_id = "2147899195"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {4c 8d 05 14 c5 06 00 ba 00 02 00 00 48 8b 4f 18 e8 ?? ?? ?? ?? 33 d2 48 8b 4f 18 ff 15 ?? ?? ?? ?? 4c 8d 0d 23 51 08 00 4c 8d 05 fc c4 06 00 ba 00 02 00 00 48 8b 4f 18 e8 ?? ?? ?? ?? 33 d2 48 8b 4f 18 ff 15 ?? ?? ?? ?? 4c 8d 0d fb 50 08 00 4c 8d 05 e4 c4 06 00}  //weight: 2, accuracy: Low
        $x_1_2 = {48 83 ec 28 4c 8d 05 f5 25 08 00 33 d2 33 c9 ff 15}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_EM_2147901026_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.EM!MTB"
        threat_id = "2147901026"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {41 8b 40 04 41 03 c2 48 98 48 8d 0c 40 41 8b 00 41 03 c3 49 83 c0 08}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_EM_2147901026_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.EM!MTB"
        threat_id = "2147901026"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Game Repack Install" wide //weight: 1
        $x_1_2 = {2e 74 68 65 6d 69 64 61 00 a0 73 00 00 60 15 00 00 00 00 00 00 b2 0c}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_EM_2147901026_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.EM!MTB"
        threat_id = "2147901026"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "jPa3hpzBvq" ascii //weight: 1
        $x_1_2 = "Discord DM : _encrypt3d." ascii //weight: 1
        $x_1_3 = "\\StarHighSrcFixV3\\Blue loader\\Blue loader" ascii //weight: 1
        $x_1_4 = "Star_High" ascii //weight: 1
        $x_1_5 = "p2j1rac" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_EM_2147901026_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.EM!MTB"
        threat_id = "2147901026"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "I Follow You.dll" ascii //weight: 1
        $x_1_2 = "I_Follow_You_aujdaw" ascii //weight: 1
        $x_1_3 = "GetTempPathA" ascii //weight: 1
        $x_1_4 = "CopyFileA" ascii //weight: 1
        $x_1_5 = "WinExec" ascii //weight: 1
        $x_1_6 = "WinHttpReceiveResponse" ascii //weight: 1
        $x_1_7 = "ceilf" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_EM_2147901026_4
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.EM!MTB"
        threat_id = "2147901026"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "D:\\Desktop\\TheDLL\\x64\\Release\\TheDLL.pdb" ascii //weight: 1
        $x_1_2 = "JLI_InitArgProcessing" ascii //weight: 1
        $x_1_3 = "URLDownloadToFileW" ascii //weight: 1
        $x_1_4 = "OpenMutexA" ascii //weight: 1
        $x_1_5 = "CreateThread" ascii //weight: 1
        $x_1_6 = "GetTempPathW" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_EM_2147901026_5
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.EM!MTB"
        threat_id = "2147901026"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "EasyAntiCheat.sys" ascii //weight: 1
        $x_1_2 = "EacExploit.pdb" ascii //weight: 1
        $x_1_3 = "\\Device\\injdrv" ascii //weight: 1
        $x_1_4 = "\\DosDevices\\injdrv" ascii //weight: 1
        $x_1_5 = "\\Driver\\injdrv" ascii //weight: 1
        $x_1_6 = "PsLoadedModuleList" ascii //weight: 1
        $x_1_7 = "[-] Failed to get temp path" ascii //weight: 1
        $x_1_8 = "Failed to open file for writing." ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_NZA_2147901505_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.NZA!MTB"
        threat_id = "2147901505"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {e8 10 57 00 00 33 d2 48 8d 8c 24 ?? ?? ?? ?? e8 69 1c 00 00 48 8b 8c 24 ?? ?? ?? ?? 48 8d 84 24 ?? ?? ?? ?? 48 89 41 40 48 8d 8c 24 50 01}  //weight: 3, accuracy: Low
        $x_3_2 = {eb 10 33 db 89 9c 24 ?? ?? ?? ?? 48 8d 35 a2 37 fd ff bf ?? ?? ?? ?? 8b cf e8 16 36}  //weight: 3, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_NZ_2147901866_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.NZ!MTB"
        threat_id = "2147901866"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Hus Loader.pdb" ascii //weight: 1
        $x_1_2 = "Key doesnt exist !" ascii //weight: 1
        $x_1_3 = "dsc.gg/rive" ascii //weight: 1
        $x_1_4 = "HusClass" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_NZ_2147901866_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.NZ!MTB"
        threat_id = "2147901866"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "start cmd /C" ascii //weight: 1
        $x_1_2 = "CreateRemoteThread" ascii //weight: 1
        $x_1_3 = "ReadProcessMemory" ascii //weight: 1
        $x_1_4 = "VeriSignMPKI-2-3950" ascii //weight: 1
        $x_1_5 = "OR_1P4RP41" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_NZ_2147901866_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.NZ!MTB"
        threat_id = "2147901866"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "HiveNightmare.pdb" ascii //weight: 2
        $x_2_2 = "list snapshots with vssadmin list shadows" ascii //weight: 2
        $x_2_3 = "permission issue rather than vulnerability issue, make sure you're running from a folder where you can write to" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_RX_2147903573_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.RX!MTB"
        threat_id = "2147903573"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {0f b6 ca 49 8b c0 80 e1 07 c0 e1 03 48 d3 e8 42 30 04 0a 48 ff c2 48 81 fa 0b 27 00 00 72 e1}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_GZZ_2147905373_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.GZZ!MTB"
        threat_id = "2147905373"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {48 ff c0 48 31 d0 48 c7 c2 ?? ?? ?? ?? 48 31 c0 48 89 05 ?? ?? ?? ?? 4c 01 35 ?? ?? ?? ?? 48 89 f8 50 8f 05 ?? ?? ?? ?? 48 83 f0 ?? 48 31 d0 4c 89 e0 50 8f 05}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_GZZ_2147905373_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.GZZ!MTB"
        threat_id = "2147905373"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "taskkill /f /im ProcessHacker.exe" ascii //weight: 1
        $x_1_2 = "taskkill /f /im FiddlerEverywhere.exe" ascii //weight: 1
        $x_1_3 = "taskkill /f /im OllyDbg.exe" ascii //weight: 1
        $x_1_4 = "taskkill /f /im Ida64.exe" ascii //weight: 1
        $x_1_5 = "\\\\.\\kprocesshacker" ascii //weight: 1
        $x_1_6 = "cdn.discordapp.com/attachments" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_EC_2147905565_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.EC!MTB"
        threat_id = "2147905565"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {48 89 d0 48 c1 e8 02 48 31 d0 48 89 c2 48 c1 ea 15 48 31 c2 48 89 d0 48 c1 e8 16 48 31 d0}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_EC_2147905565_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.EC!MTB"
        threat_id = "2147905565"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "Balling!" ascii //weight: 2
        $x_2_2 = "79.174.92.22" ascii //weight: 2
        $x_2_3 = "Fatal error in host name resolving" ascii //weight: 2
        $x_1_4 = {48 89 44 24 30 48 c7 44 24 48 87 69 00 00 48 c7 44 24 40 84 03 00 00 b9 02 02 00 00}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_EC_2147905565_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.EC!MTB"
        threat_id = "2147905565"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "0AfQRP1dht4aRQo31fjQO7C3MuNHwlzNOgx1ZAg==" ascii //weight: 1
        $x_1_2 = "WVY3KZnpiFVzltHbFlr5U2Z30T2llQB1ZKkUGcJVQFxtNW2NL1R3ppZZhpWDSlJhDFF1cFaVxjWVkd3JaWYH7Xw==" ascii //weight: 1
        $x_1_3 = "VWhB9a0JQyMHY1DeWJT6eTR1NcBMueBy0EEFnYwLGD8koFT8ZAMzYTXLmwtkBBZ2EW3M/7JBU/GcjM2rEy4HZLQ==" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_EC_2147905565_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.EC!MTB"
        threat_id = "2147905565"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Desactivado Internet!" ascii //weight: 1
        $x_1_2 = "Stream Mode  DESACTIVADO" ascii //weight: 1
        $x_1_3 = "netsh advfirewall firewall delete rule name" ascii //weight: 1
        $x_1_4 = "NOSKILL RAFA.pdb" ascii //weight: 1
        $x_1_5 = "URLDownloadToFileA" ascii //weight: 1
        $x_1_6 = "TrackMouseEvent" ascii //weight: 1
        $x_1_7 = "CheckRemoteDebuggerPresent" ascii //weight: 1
        $x_1_8 = "CreateRemoteThread" ascii //weight: 1
        $x_1_9 = "WriteProcessMemory" ascii //weight: 1
        $x_1_10 = "ResumeThread" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_EC_2147905565_4
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.EC!MTB"
        threat_id = "2147905565"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "powershell.exe-Command" ascii //weight: 1
        $x_1_2 = "$tasks = Get-ScheduledTask | Where-Object {" ascii //weight: 1
        $x_1_3 = "foreach ($task in $tasks) {" ascii //weight: 1
        $x_1_4 = "Clear-RecycleBin -Force -ErrorAction SilentlyContinueC:\\Users\\Public" ascii //weight: 1
        $x_1_5 = "C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\StartupUSERPROFILEFailed to get USERPROFILE" ascii //weight: 1
        $x_1_6 = "$buffer[$count] = [byte]($tempFiles[$i])" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_NC_2147908386_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.NC!MTB"
        threat_id = "2147908386"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "powershell -NoProfile -ExecutionPolicy bypass -windowstyle hidden -Command" ascii //weight: 5
        $x_5_2 = "-NoProfile -windowstyle hidden -ExecutionPolicy bypass -Command " ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_RM_2147908400_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.RM!MTB"
        threat_id = "2147908400"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "NeekroAgain\\Desktop\\esp + aim meu ultimo\\esp final testar coisas - Copia - Copia - Copia - Copia\\Valorant-External-main\\x64\\Release" ascii //weight: 1
        $x_1_2 = "rasfdtyasdas.pdb" ascii //weight: 1
        $x_1_3 = "sdfgdfgfd.pdb" ascii //weight: 1
        $x_1_4 = "iasuidosdf.pdb" ascii //weight: 1
        $x_1_5 = "im MESTEResp final testar coisas - Copia - Copia - Copia - CopiaValorant - External - mainValorantOptimusPrinceps.ttf" ascii //weight: 1
        $x_1_6 = "\\temple.rar" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (4 of ($x*))
}

rule Trojan_Win64_Zusy_AJJ_2147910064_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.AJJ!MTB"
        threat_id = "2147910064"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {8b c7 0f 1f 40 ?? 8d 48 58 41 30 0c 00 48 ff c0 48 83 f8 0b 72}  //weight: 1, accuracy: Low
        $x_1_2 = {33 c0 0f 1f 84 00 ?? ?? ?? ?? 8d 50 58 30 14 08 48 ff c0 48 83 f8 43 72}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_AMAA_2147912509_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.AMAA!MTB"
        threat_id = "2147912509"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {99 f7 f9 83 c2 61 c1 e2 18 c1 fa 18 88 55 ff e8 ?? ?? ?? ?? b9 1a 00 00 00 99 f7 f9 83 c2 61 c1 e2 18 c1 fa 18 88 55 fe e8 ?? ?? ?? ?? b9 1a 00 00 00 99 f7 f9 83 c2 61 c1 e2 18 c1 fa 18 88 55 fd e8}  //weight: 2, accuracy: Low
        $x_2_2 = "v5.mrmpzjjhn3sgtq5w.pro" ascii //weight: 2
        $x_1_3 = "isapi/isapiv5.dll/v5" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_AR_2147913081_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.AR!MTB"
        threat_id = "2147913081"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_8_1 = {40 80 f6 75 31 ff 43 38 34 18 40 0f 9f c7 48 f7 df 48 29 f8 49 ff c3 49 3b cb}  //weight: 8, accuracy: High
        $x_9_2 = {31 f6 49 33 f1 b9 ?? ?? ?? ?? 48 f7 d6 80 f1 ?? 48 d3 ee 49 c1 e9 ?? 49 09 f1 4d 21 f1 49 03 e9}  //weight: 9, accuracy: Low
        $x_3_3 = {30 11 48 ff c1 48 c1 c2 ?? 48 3b c1 75}  //weight: 3, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_AR_2147913081_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.AR!MTB"
        threat_id = "2147913081"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {74 00 70 00 3a 00 2f 00 2f 00 35 00 32 00 2e 00 37 00 34 00 2e 00 [0-10] 2f 00 73 00 74 00 6f 00 72 00 61 00 67 00 65 00 2f 00 69 00 6e 00 73 00 74 00 61 00 6c 00 6c 00 2e 00 65 00 78 00 65 00}  //weight: 10, accuracy: Low
        $x_10_2 = {74 70 3a 2f 2f 35 32 2e 37 34 2e [0-10] 2f 73 74 6f 72 61 67 65 2f 69 6e 73 74 61 6c 6c 2e 65 78 65}  //weight: 10, accuracy: Low
        $x_5_3 = "amvrtilib_host.exe" ascii //weight: 5
        $x_3_4 = "echo Run host_test ... >nul & del /f /q" ascii //weight: 3
        $x_2_5 = "Failed to create blocked_ips.txt" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_10_*) and 1 of ($x_5_*) and 1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((2 of ($x_10_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Zusy_AR_2147913081_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.AR!MTB"
        threat_id = "2147913081"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {48 2b e0 48 8b 05 ?? ?? 00 00 48 33 c4 48 89 84 24 ?? ?? 00 00 48 8b f9 b9 ?? ?? 00 00 ff 15 ?? ?? 00 00 b9 ?? ?? 00 00 48 8d 54 24 ?? 48 8b f0 ff 15 ?? ?? 00 00 48 8b 4f 08 0f b7 09 ff 15 ?? ?? 00 00 48 8b 0f 48 8b 09 ff 15 ?? ?? 00 00 ba 02 00 00 00 8b ca 44 8d 42 0f ff 15}  //weight: 5, accuracy: Low
        $x_5_2 = {48 2b e0 48 8b 05 ?? ?? 00 00 48 33 c4 48 89 84 24 ?? ?? 00 00 4c 8b ?? 48 8b 49 08 0f b7 09 ff 15 ?? ?? 00 00 49 8b 0e 48 8b 09 ff 15 ?? ?? 00 00 b9 01 01 00 00 48 8d 54 24 ?? ff 15 ?? ?? 00 00 ba 02 00 00 00 8b ca 44 8d 42 0f ff 15}  //weight: 5, accuracy: Low
        $x_5_3 = {48 2b e0 48 8b 05 ?? ?? 00 00 48 33 c4 48 89 84 24 ?? ?? 00 00 4c 8b ?? 48 8d 54 24 ?? b9 01 01 00 00 ff 15 ?? ?? 00 00 49 8b ?? 08 0f b7 09 ff 15 ?? ?? 00 00 49 8b 0e 48 8b 09 ff 15 ?? ?? 00 00 ba 02 00 00 00 8b ca 44 8d 42 0f ff 15}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win64_Zusy_CCIZ_2147913302_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.CCIZ!MTB"
        threat_id = "2147913302"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "13"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Shy Product+" ascii //weight: 1
        $x_1_2 = "Dont Crack My Program" ascii //weight: 1
        $x_1_3 = "KsDumperClient.exe" wide //weight: 1
        $x_1_4 = "x64dbg.exe" wide //weight: 1
        $x_1_5 = "cheatengine - x86_64" wide //weight: 1
        $x_1_6 = "Fiddler.exe" wide //weight: 1
        $x_1_7 = "Wireshark.exe" wide //weight: 1
        $x_1_8 = "idaq64.exe" wide //weight: 1
        $x_1_9 = "idaq.exe" wide //weight: 1
        $x_1_10 = "ollydbg.exe" wide //weight: 1
        $x_1_11 = "HxD.exe" wide //weight: 1
        $x_1_12 = "procmon.exe" wide //weight: 1
        $x_1_13 = "\\\\.\\KsDumper" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_GP_2147913590_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.GP!MTB"
        threat_id = "2147913590"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_4_1 = {31 c0 85 f6 0f 48 f0 45 31 ed 44 89 ef 45 89 ee 48 01 df 48 89 f8 45 39 c6 74 0b 40 30 30 41 ff c6 48 ff c0}  //weight: 4, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_GP_2147913590_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.GP!MTB"
        threat_id = "2147913590"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {66 0f 61 d4 66 41 0f db d0 66 0f 67 ca 66 0f ef c8 0f 11 09 4c 39 c1}  //weight: 1, accuracy: High
        $x_1_2 = {48 89 da 49 89 d8 48 c1 fa 08}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_CCIG_2147913639_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.CCIG!MTB"
        threat_id = "2147913639"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "NDMzYTVjNTc2OTZlNjQ2Zjc3NzM1YzUzNzk3Mzc0NjU2ZDMzMzI1Yw==" ascii //weight: 1
        $x_1_2 = "NDg0YjQzNTUzYTVjNTM2ZjY2NzQ3NzYxNzI2NTVjNDM2YzYxNzM3MzY1NzM1YzJlNzc3Mzc2NjM1Yw==" ascii //weight: 1
        $x_1_3 = "NTM2ODY1NmM2YzVjNGY3MDY1NmU1YzYzNmY2ZDZkNjE2ZTY0" ascii //weight: 1
        $x_1_4 = "NDg0YjQzNTUzYTVjNTM2ZjY2NzQ3NzYxNzI2NTVjNDM2YzYxNzM3MzY1NzM1YzZkNzMyZDczNjU3NDc0Njk2ZTY3NzM1YzQzNzU3MjU2NjU3Mg==" ascii //weight: 1
        $x_1_5 = "NjY2ZjY0Njg2NTZjNzA2NTcy" ascii //weight: 1
        $x_1_6 = "NDg0YjQzNTUzYTVjNTM2ZjY2NzQ3NzYxNzI2NTVjNDM2YzYxNzM3MzY1NzM1YzZkNzMyZDczNjU3NDc0Njk2ZTY3NzM1Yw==" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_RE_2147914636_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.RE!MTB"
        threat_id = "2147914636"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {48 33 c4 48 89 84 24 b0 02 00 00 33 c9 ff 15 dd 14 00 00 48 8b c8 ff 15 e4 14 00 00 48 8d 05 f5 15 00 00 48 89 44 24 48 48 c7 44 24 60 ?? ?? 00 00 c6 44 24 40 00 48 c7 44 24 58 00 04 00 00 b9 02 02 00 00 48 8d 94 24 10 01 00 00 ff 15 6e 13 00 00}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_ASG_2147914787_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.ASG!MTB"
        threat_id = "2147914787"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {f6 da 1b d2 83 c2 02 ff 15 ?? ?? 00 00 49 8b 4e 18 4c 8b e0 66 89 7c 24 30 0f b7 09 ff 15 ?? ?? 00 00 49 8b 0e 66 89 44 24 32 48 8b 09 ff 15 ?? ?? 00 00 44 8d 43 10 49 8b cc 48 8d 54 24 30 89 44 24 34 ff 15}  //weight: 2, accuracy: Low
        $x_2_2 = {48 8b c8 ff 15 ?? ?? 00 00 48 8d 05 ?? ?? 00 00 48 89 44 24 48 48 c7 44 24 58 87 69 00 00 c6 44 24 40 00 48 c7 44 24 50 00 04 00 00 b9 02 01 00 00 48 8d 94 24 30 01 00 00 ff 15 ?? ?? 00 00 48 8b 4c 24 48 ff 15 ?? ?? 00 00 48 8b d8 48 85 c0}  //weight: 2, accuracy: Low
        $x_2_3 = {48 8b c8 ff 15 ?? ?? 00 00 48 8d 15 ?? ?? 00 00 48 89 54 24 50 48 c7 44 24 ?? 87 69 00 00 c6 44 24 40 00 48 c7 44 24 68 00 04 00 00 48 8b ?? ?? 20 00 00 e8 ?? ?? ff ff 48 8d 15 ?? ?? ff ff 48 8b c8 ff 15 ?? ?? 00 00 b9 02 01 00 00 48 8d 55 30 ff 15 ?? ?? 00 00 48 8b 4c 24 50 ff 15 ?? ?? 00 00 48 8b d8 48 85 c0}  //weight: 2, accuracy: Low
        $x_2_4 = {48 8b c8 ff 15 ?? ?? 00 00 48 8d 05 ?? ?? 00 00 48 89 44 24 58 48 c7 44 24 70 87 69 00 00 c6 44 24 50 00 48 c7 44 24 68 00 04 00 00 b9 02 02 00 00 48 8d 55 40 ff 15 ?? ?? 00 00 48 8b 4c 24 58 ff 15 ?? ?? 00 00 48 8b d8 48 85 c0}  //weight: 2, accuracy: Low
        $x_2_5 = {48 2b e0 48 8b 05 ?? ?? 00 00 48 33 c4 48 89 84 24 70 15 00 00 48 8b f1 48 8d 54 24 40 b9 01 01 00 00 ff 15 ?? ?? 00 00 bb 02 00 00 00 8b d3 8b cb 44 8d 43 0f ff 15 ?? ?? 00 00 48 8b 4e 18 4c 8b e0 66 89 5c 24 30 0f b7 09 ff 15 ?? ?? 00 00 48 8b 0e 66 89 44 24 32 48 8b 09 ff 15 ?? ?? 00 00 89 44 24 34 44 8d 43 0e 48 8d 54 24 30 49 8b cc 33 c0 48 89 44 24 38 ff 15 ?? ?? 00 00 e8}  //weight: 2, accuracy: Low
        $x_1_6 = "Send failure" ascii //weight: 1
        $x_1_7 = "Can't connect!" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((2 of ($x_2_*) and 1 of ($x_1_*))) or
            ((3 of ($x_2_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Zusy_ASH_2147914994_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.ASH!MTB"
        threat_id = "2147914994"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {33 c9 ff 15 ?? ?? 00 00 48 8b c8 ff 15 ?? ?? 00 00 48 8d 05 ?? ?? 00 00 48 89 44 24 48 48 c7 44 24 60 87 69 00 00 c6 44 24 40 00 48 c7 44 24 58 00 04 00 00 b9 02 02 00 00 48 8d 94 24 10 01 00 00 ff 15 ?? ?? 00 00 48 8b 4c 24 48 ff 15 ?? ?? 00 00 48 8b d8 48 85 c0 75}  //weight: 2, accuracy: Low
        $x_2_2 = {44 8d 47 0f ff 15 ?? ?? 00 00 49 8b 4e 08 48 8b d8 66 89 7c 24 40 48 89 44 24 38 0f b7 09 ff 15 ?? ?? 00 00 49 8b 0e 66 89 44 24 42 48 8b 09 ff 15 ?? ?? 00 00 89 44 24 44 44 8d 47 0e 48 8d 54 24 40 48 8b cb 33 c0 48 89 44 24 48 ff 15}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_AQ_2147916603_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.AQ!MTB"
        threat_id = "2147916603"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {0f b7 ce ff 15 ?? ?? 00 00 66 89 44 24 2a 48 8d 46 01 0f b7 f0 41 b8 10 00 00 00 48 8d 54 24 28 48 8b cd ff 15 ?? ?? 00 00 48 8b 47 10 33 db 48 8b 08 48 85 c9 74}  //weight: 5, accuracy: Low
        $x_5_2 = {0f b7 09 ff 15 ?? ?? 00 00 48 8b 0f 66 89 44 24 ?? 48 8b 09 ff 15 ?? ?? 00 00 89 44 24 ?? 44 8d 43 0f 33 c0 8b d3 8b cb 48 89 44 24 ?? ff 15}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win64_Zusy_HNC_2147918078_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.HNC!MTB"
        threat_id = "2147918078"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {9a 73 67 65 67 66 62 65 68 62 66 6a 89 66 66 6f 68 66 6f 69 6a 63 6b 66 6b 6b 65 6d 6d 8f 71 64}  //weight: 5, accuracy: High
        $x_1_2 = {24 40 48 8d 15 ab 58 00 00 4c 89 e1 e8 69 00 00 30 34 20 2d 20 44 6f 77 6e 6c 6f 61 64 73 2e 6c 6e 6b 00 6c 6e 6b 00 00 1c 0f 01 01 03 00 00 00}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_HNG_2147919602_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.HNG!MTB"
        threat_id = "2147919602"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {56 69 72 74 c7 45 ?? 75 61 6c 50 c7 45 ?? 72 6f 74 65 66 c7 45 ?? 63 74 c6 45 de 00 c7 45 ?? 43 72 65 61 c7 45 ?? 74 65 54 68 c7 45 ?? 72 65 61 64 c6 45 cc 00 c7 45 ?? 57 61 69 74 c7 45 ?? 46 6f 72 53 c7 45 ?? 69 6e 67 6c c7 45 ?? 65 4f 62 6a c7 45 ?? 65 63 74 00 ff}  //weight: 5, accuracy: Low
        $x_1_2 = {66 0f 1f 44 00 00 80 31}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_HNE_2147919616_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.HNE!MTB"
        threat_id = "2147919616"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "16"
        strings_accuracy = "Low"
    strings:
        $x_11_1 = {48 83 ec 28 48 8d 0d ?? ?? ?? ?? ?? ?? ?? ?? 00 45 31 c0 31 d2 31 c9 e8}  //weight: 11, accuracy: Low
        $x_5_2 = {2e 6c 6e 6b 00 [0-4] 6e 6b 00 [0-8] [0-34] 00 00 ?? 14 00 00 ?? 03 03 03 [0-16] 03 03 03 03 03}  //weight: 5, accuracy: Low
        $x_5_3 = {00 00 64 65 73 6b 74 6f 70 2e 69 6e 69 00 ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? 00 ?? ?? 00 00 ?? 14 00 00 ?? ?? ?? 02 ?? 02 ?? 02 ?? 02 ?? 02 ?? 02 ?? 02 ?? 02 11 02 ?? 02 11 02 ?? 02 ?? 02 1b 02 ?? 02}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_11_*) and 1 of ($x_5_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Zusy_GNM_2147920028_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.GNM!MTB"
        threat_id = "2147920028"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {80 32 f4 9a b2 ab 02 3e e4 97 12 1e 25 f4 65 8e ce 8a 56 40 f7 62 0c 95 5b 61 e1}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_PA_2147920701_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.PA!MTB"
        threat_id = "2147920701"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = "desktop.ini" ascii //weight: 1
        $x_1_2 = "%s=!!! %s WILL NOT CONVERT !!!" ascii //weight: 1
        $x_4_3 = {48 83 ec 28 48 8d 0d [0-4] e8 [0-4] 45 31 c0 31 d2 31 c9 e8 [0-4] 45 31 c0 31 d2 31 c9 e8 [0-4] 45 31 c0 31 d2 31 c9 e8}  //weight: 4, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_HNL_2147921835_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.HNL!MTB"
        threat_id = "2147921835"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {15 6a 73 6f 6e 3a 22 69 74 65 72 61 74 6f 72 5f 73 6c 69 63 65 22}  //weight: 1, accuracy: High
        $x_2_2 = {00 6d 61 69 6e 2e 44 4c 4c 57 4d 61 69 6e 00 00 00 00 00 00 00 00 00}  //weight: 2, accuracy: High
        $x_3_3 = "json:\"client_id,omitempty" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_GZH_2147923365_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.GZH!MTB"
        threat_id = "2147923365"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {48 c1 c0 20 49 89 01 49 03 00 49 89 00 48 33 02 48 c1 c8 ?? 48 89 02 4c 8b 11 4c 03 54 24 ?? 4c 01 d0 48 89 01 49 33 01 48 c1 c8 ?? 49 89 01 49 03 00 49 89 00 48 33 02 48 d1 c0 48 89 02}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_AMS_2147924245_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.AMS!MTB"
        threat_id = "2147924245"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_4_1 = "StealerDLL\\x64\\Release\\STEALERDLL.pdb" ascii //weight: 4
        $x_2_2 = "Monero\\wallets" ascii //weight: 2
        $x_2_3 = "Thunderbird\\Profiles" ascii //weight: 2
        $x_1_4 = "9375CFF0413111d3B88A00104B2A6676" ascii //weight: 1
        $x_1_5 = "netsh wlan show profiles" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_AMS_2147924245_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.AMS!MTB"
        threat_id = "2147924245"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "xSYEfJuEfwHwFm8ccglYY4fxpXYJTpqTqT3Rvr1W5640aab2" ascii //weight: 3
        $x_3_2 = "\\Users\\Public\\webdata\\info.dat" ascii //weight: 3
        $x_1_3 = "WebSvc ... RegisterMachine w_sUUID" ascii //weight: 1
        $x_1_4 = "/C taskkill /IM %s /F" ascii //weight: 1
        $x_1_5 = "\\Google\\Chrome\\Application\\chrome.exe\" --restore-last-session" ascii //weight: 1
        $x_1_6 = "dash.zintrack.com" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_ARA_2147925402_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.ARA!MTB"
        threat_id = "2147925402"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {0f b6 c1 43 32 04 10 4d 8d 40 01 2a c2 ff c2 42 88 44 05 2e 83 fa 10 7c e7}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_GPS_2147927297_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.GPS!MTB"
        threat_id = "2147927297"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {8d 41 8b 30 04 0a 48 ff c1 48 83 f9}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_C_2147927562_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.C!MTB"
        threat_id = "2147927562"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {01 d0 c1 e0 03 89 c2 8b 45 d8 01 d0 89 45 d4 8b 45 d4 8b 40 24 25 00 00 00 20}  //weight: 20, accuracy: High
        $x_15_2 = {0f b6 55 f3 8b 45 d0 01 d0 0f b6 10 0f b6 45 f3 0f b6 44 05 ba 38 c2 0f 94 c0 0f b6 c0 21 45 f4}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_C_2147927562_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.C!MTB"
        threat_id = "2147927562"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "100"
        strings_accuracy = "High"
    strings:
        $x_40_1 = "  Firewall:   DISABLED or unknown" ascii //weight: 40
        $x_30_2 = "  EDR/AV Processes: none detected" ascii //weight: 30
        $x_20_3 = "  EDR/AV Processes Detected:" ascii //weight: 20
        $x_10_4 = "  Firewall:   ENABLED" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_C_2147927562_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.C!MTB"
        threat_id = "2147927562"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "[AntiDebug] PEB successfully patched." ascii //weight: 10
        $x_5_2 = "Attempting to grab browser:" ascii //weight: 5
        $x_3_3 = "] Starting capture routine. Exe:" ascii //weight: 3
        $x_2_4 = "termux-for-brawser.pdb" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_C_2147927562_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.C!MTB"
        threat_id = "2147927562"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "[-] Failed to create persistence file. Exiting." ascii //weight: 1
        $x_1_2 = "[-] Failed to create kernel timer." ascii //weight: 1
        $x_1_3 = "[-] Connecting to unlockmyfiles.biz:443..." ascii //weight: 1
        $x_1_4 = "[-] Connection timed out. Unable to download secret_key.txt" ascii //weight: 1
        $x_1_5 = "[-] Connecting to unlockmyfiles.biz:80..." ascii //weight: 1
        $x_1_6 = "ntuser_cache.dat" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_D_2147927563_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.D!MTB"
        threat_id = "2147927563"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "150"
        strings_accuracy = "High"
    strings:
        $x_50_1 = "Local\\HVNCAgentSingleton_v1" ascii //weight: 50
        $x_40_2 = "=== Installing persistence (flags=0x%02x) ===" ascii //weight: 40
        $x_30_3 = "[*] Persistence: AppData copy    ->  %s" ascii //weight: 30
        $x_20_4 = "[*] Persistence: Startup folder  ->  %s" ascii //weight: 20
        $x_10_5 = "[*] Persistence: Task Scheduler   ->  %s" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_D_2147927563_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.D!MTB"
        threat_id = "2147927563"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "/screenshot - take and send screenshot" ascii //weight: 1
        $x_1_2 = "/url <link> - open URL in browser" ascii //weight: 1
        $x_1_3 = "/keys <combo> - simulate key combo" ascii //weight: 1
        $x_1_4 = "/reboot - reboot PC" ascii //weight: 1
        $x_1_5 = "/shutdown - shutdown PC" ascii //weight: 1
        $x_1_6 = "/demon - trigger BSOD" ascii //weight: 1
        $x_1_7 = "/download <url> - download file" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_YAC_2147927681_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.YAC!MTB"
        threat_id = "2147927681"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {41 ff c0 48 f7 e1 48 c1 ea ?? 48 6b c2 ?? 48 2b c8 49 0f af cf 8a 44 0d ?? 43 32 04 0a 41 88 01}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_YAD_2147928276_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.YAD!MTB"
        threat_id = "2147928276"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {48 31 d0 58 44 30 14 0f 48 ff c1 48 89 c8}  //weight: 10, accuracy: High
        $x_1_2 = {48 09 d0 48 21 d9 48 29 c8 48 31 d1 48 89 c1 48 01 c8 48 ff c9 48 ff c3 48 ff cf}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_YAF_2147928543_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.YAF!MTB"
        threat_id = "2147928543"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "Low"
    strings:
        $x_8_1 = {6b c6 04 d9 9c 28 90 fe ff ff ff c6 e9 ?? ?? ?? ?? d8 f7 93}  //weight: 8, accuracy: Low
        $x_1_2 = {c8 80 00 00 48 81 ec}  //weight: 1, accuracy: High
        $x_1_3 = {9b db e3 e9 cc 6f fd ff}  //weight: 1, accuracy: High
        $x_1_4 = {ad 48 83 ee 03 35 ?? ?? ?? ?? e9 ?? ?? ?? ?? 52 02 ef 2d}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_YAK_2147928749_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.YAK!MTB"
        threat_id = "2147928749"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "Low"
    strings:
        $x_11_1 = {32 c3 48 8d 3f 48 8d 3f 02 c3 48 8d 3f 32 c3 48 8d 3f 48 8d 3f 48 8d 3f 2a c3 48 8d 3f 48 8d 3f 48 8d 3f 48 8d 3f 32 c3 48 8d 3f e9}  //weight: 11, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_YAM_2147928972_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.YAM!MTB"
        threat_id = "2147928972"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {c8 80 00 00 48 83 ec 60 e9}  //weight: 1, accuracy: High
        $x_10_2 = {48 8d 3f 32 c3 48 8d 3f [0-6] 02 c3 48 8d 3f 32 c3 48 8d 3f e9}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_ASJ_2147928987_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.ASJ!MTB"
        threat_id = "2147928987"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_4_1 = {48 f7 e1 48 8b c1 48 2b c2 48 d1 e8 48 03 c2 48 c1 e8 04 48 6b c0 ?? 48 2b c8 49 0f af cf 0f b6 44 0d ?? 41 32 44 31 fc 41 88 41 ff 49 ff cc 0f}  //weight: 4, accuracy: Low
        $x_1_2 = {44 8d 4b 04 ba 00 ba 01 00 33 c9 41 b8 00 30 00 00 ff 15}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_HNAE_2147929023_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.HNAE!MTB"
        threat_id = "2147929023"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {9b 92 e4 c1 fe e1 e6 e7 e4 e5 1a 37 4e 5c 65 66 6b 69 64 52 64 68 65 65 4d 67 70 78 2a 17 0e 0f}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_HNS_2147929544_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.HNS!MTB"
        threat_id = "2147929544"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {53 00 74 00 72 00 69 00 6e 00 67 00 46 00 69 00 6c 00 65 00 49 00 6e 00 66 00 6f 00 00 00 18 00 00 00 01 00 30 00 38 00 30 00 39 00 30 00 34 00 42 00 30 00 00 00 44 00 00 00 01 00 56 00 61 00 72 00 46 00 69 00 6c 00 65 00 49 00 6e 00 66 00 6f 00 00 00 00 00 24 00 04 00 00 00 54 00 72 00 61 00 6e 00 73 00 6c 00 61 00 74 00 69 00 6f 00 6e 00 00 00 00 00}  //weight: 1, accuracy: High
        $x_2_2 = {ff ff ff 00 c3 c3 c3 c1 c7 c7 c7 ff ee ee ee fc fd fd fd ff f9 f9 f9 ff fa fa fa ff fa fa fa ff f9 f9 f9 ff f9 f9 f9 ff f9 f9 f9 ff f9 f9 f9 ff}  //weight: 2, accuracy: High
        $x_1_3 = "AutoIt3ExecuteScript" wide //weight: 1
        $x_1_4 = "AutoIt3ExecuteLine" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_HNAP_2147931545_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.HNAP!MTB"
        threat_id = "2147931545"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "High"
    strings:
        $x_7_1 = "vSRxEHtGTeVQLLRoEVpjWdrWTEMSdzpVinmQFKYdwHFfidJiTRiAazgrREpzjCLbgkQWPqobgYJkIFcfKEYFPgnMyVGEdccQOuJHRyYQavjpslirWtLiXFTyzlUtAKmOMEMXRbGO" ascii //weight: 7
        $x_7_2 = "mkhViulPiqHHOEocCvVciLqRTwkgwGHcgRTBlPKkkAxFVLqMHzFlfCAAbgSacgxeBLbMyapxQwMTuurdnFbXCkXxaImi" ascii //weight: 7
        $x_2_3 = "Zeba]JGUh{DJjehFeX" ascii //weight: 2
        $x_2_4 = "Zn(X\\ck+O|jvTG}!mcU@a^" ascii //weight: 2
        $x_2_5 = "Wtd{T}hItyDgnEbcXC" ascii //weight: 2
        $x_2_6 = "dAIttvIybAxgAgNf" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_7_*) and 2 of ($x_2_*))) or
            ((2 of ($x_7_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Zusy_ARAX_2147931743_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.ARAX!MTB"
        threat_id = "2147931743"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "\\stopmpernigga.pdb" ascii //weight: 2
        $x_2_2 = "SOFTWARE\\Classes\\mscfile\\shell\\open\\command" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_ARAX_2147931743_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.ARAX!MTB"
        threat_id = "2147931743"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {48 8b 04 24 48 ff c0 48 89 04 24 48 8b 44 24 28 48 39 04 24 73 2e 0f b6 44 24 30 48 8b 0c 24 48 8b 54 24 08 48 03 d1 48 8b ca 0f b6 09 33 c8 8b c1 48 8b 0c 24 48 8b 54 24 08 48 03 d1 48 8b ca 88 01 eb bc}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_GTN_2147932306_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.GTN!MTB"
        threat_id = "2147932306"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {40 34 52 2a cd fe 40 d4 b6 5e 32 01 bf ?? ?? ?? ?? 40 22 38 0c 32}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_GTP_2147932370_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.GTP!MTB"
        threat_id = "2147932370"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "discord.gg" ascii //weight: 1
        $x_1_2 = "Spotify Recoil Macro" ascii //weight: 1
        $x_2_3 = "discord.com/users/993976505627586591sssssssss" wide //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_AL_2147932448_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.AL!MTB"
        threat_id = "2147932448"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {48 83 c2 01 48 83 c1 01 83 f0 ?? 88 41 ?? 0f b6 02 84 c0 75}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_GNE_2147933011_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.GNE!MTB"
        threat_id = "2147933011"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {0f be 04 17 48 ff c2 03 c3 69 d8 01 01 00 00 8b c3 c1 e8 06 33 d8 48 3b d1}  //weight: 5, accuracy: High
        $x_5_2 = {63 66 43 91 c7 05 ?? ?? ?? ?? 02 94 5b 0a c7 05 ?? ?? ?? ?? 81 d9 9b 36 c7 05}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_BR_2147933853_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.BR!MTB"
        threat_id = "2147933853"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_4_1 = {80 74 24 21 ?? 80 74 24 22 ?? 80 74 24 23 ?? 80 74 24 24 ?? 80 74 24 25 ?? 80 74 24 26 ?? 80 74 24 27 ?? 66 89 4c 24 28 80 f1 ?? 80 74 24 29 ?? 34 ?? c6 44 24 20 49 88 44 24 2a 48 8d 44 24 20 88 4c 24 28}  //weight: 4, accuracy: Low
        $x_1_2 = {c1 e8 1f 03 d0 0f be c2 6b d0 ?? 0f b6 c1 ff c1 2a c2 04 ?? 41 30 40 ff 83 f9}  //weight: 1, accuracy: Low
        $x_1_3 = {c1 e8 1f 03 d0 b8 01 00 00 00 2a c2 0f be c0 6b d0 ?? 02 d1 ff c1 41 30 50 ff 83 f9}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_4_*) and 1 of ($x_1_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Zusy_SIC_2147935241_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.SIC!MTB"
        threat_id = "2147935241"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {48 8d 6c 24 50 48 89 d6 48 89 cf 48 8d 4d d8 48 89 fa 49 89 f0 e8 2f 37 01 00 0f b6 45 d8 48 8b 4d e8 48 8b 55 f8 44 0f b6 c0 4c 8d 0d ec e2 42 00}  //weight: 1, accuracy: High
        $x_2_2 = "PatriotSoft" wide //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_SAI_2147935243_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.SAI!MTB"
        threat_id = "2147935243"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {e8 9c 41 00 00 48 8b 44 24 70 48 63 48 04 48 8d 3d ?? ?? ?? 00 48 89 7c 0c 70 48 8b 44 24 70 48 63 48 04 8d ?? ?? ?? ff ff 89 54 0c 6c 48 8b cb 48 83 7d f8 00}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_AZY_2147935359_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.AZY!MTB"
        threat_id = "2147935359"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {44 8b c0 48 8d 95 ?? ?? ?? ?? 48 8d 4d 80 e8 ?? ?? ?? ?? 4c 8d 4c 24 78 41 b8 00 08 00 00 48 8d 95 ?? ?? ?? ?? 48 8b cb ff 15}  //weight: 3, accuracy: Low
        $x_1_2 = {4c 89 74 24 28 c7 44 24 20 00 00 00 80 45 33 c9 45 33 c0 48 8b d0 48 8b ce ff 15}  //weight: 1, accuracy: High
        $x_2_3 = "lognationprimecarraro.com/settings/config2.zip" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_AZY_2147935359_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.AZY!MTB"
        threat_id = "2147935359"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {44 8b 15 71 0b 77 00 65 4c 8b 1c 25 58 00 00 00 4f 8b 1c d3 41 ba 30 00 00 00 4d 03 d3 4c 8b 1c 24 4c 89 51 10 48 89 69 08 4c 89 19 4c 8d 5c 24 08 c7 41 18 00 80 00 00 4c 89 59 20 49 89 4a 40}  //weight: 1, accuracy: High
        $x_3_2 = {8b 05 cf 00 77 00 65 48 8b 1c 25 58 00 00 00 48 8b 1c c3 b8 30 00 00 00 48 03 c3 48 89 84 24 c0 00 00 00 f0 83 60 38 ef 48 8b 42 18 48 8b 18 48 8b 42 20 48 8b 28 48 8b 42 28 48 8b 30 48 8b 42 30 48 8b 38 48 8b 42 58 4c 8b 20 48 8b 42 60 4c 8b 28 48 8b 42 68 4c 8b 30 48 8b 42 70 4c 8b 38}  //weight: 3, accuracy: High
        $x_2_3 = "infinitycheats\\GameHelpersLoader__NEW\\bin\\Release\\net8.0\\win-x64\\native\\GameHelpersLoader__NEW.pdb" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_A_2147936264_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.A!MTB"
        threat_id = "2147936264"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_7_1 = "%s HMAC check failed: wrong key, or file corrupted." wide //weight: 7
        $x_2_2 = "Start decrypting files..." wide //weight: 2
        $x_1_3 = "Files decrypted!" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_A_2147936264_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.A!MTB"
        threat_id = "2147936264"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {66 85 c0 79 1d 49 8b 4c 24 08 49 2b 0c 24 48 c1 f9 05 48 ff c9 49 63 c7 48 3b c1 73 05 41 ff c7 eb 2a}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_A_2147936264_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.A!MTB"
        threat_id = "2147936264"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {83 f2 3c 09 d1 8b 09 2d 3b 05 16 46 83 c0 1c 05 3b 05 16 46 2d 7d 1c 5b bc 01 c8 8b 80 7d 1c 5b bc}  //weight: 20, accuracy: High
        $x_15_2 = {89 c8 25 ff 00 ff ff 88 e9 fe c9 0f b6 c9 c1 e1 08 8a 54 08 10 80 c2 04 88 54 08 10}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_A_2147936264_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.A!MTB"
        threat_id = "2147936264"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {c7 45 94 0e 40 13 eb c7 45 98 49 f8 dd e4 c7 45 9c 9c d7 b8 4f c7 45 a0 ea df 0e 40}  //weight: 30, accuracy: High
        $x_20_2 = {0f b7 4c 15 96 48 8d 45 a8 66 33 4c 15 88 48 8d 52 ?? 49 83 f8 ?? 48 0f 47 45 a8 48 ff c7 66 89 4c ?? fe 48 83 ff ?? 73}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_A_2147936264_4
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.A!MTB"
        threat_id = "2147936264"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {48 8b 9c 24 78 01 00 00 48 8b bc 24 50 01 00 00 49 63 e8 40 fe c6 40 c0 ee a0 48 81 c4 58 01 00 00 48 87 ee 66 f7 d5 5e 66 87 ed 5d e9 00 00 00 00}  //weight: 1, accuracy: High
        $x_1_2 = {80 7f 01 23 e9 05 00 00 00 0f ca 66 f7 d2 48 8d 57 01 e9 00 00 00 00 0f 85 6c 00 00 00 0f b6 57 02 48 3b f4 48 83 c7 02 84 d2 e9 00 00 00 00}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_A_2147936264_5
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.A!MTB"
        threat_id = "2147936264"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "60"
        strings_accuracy = "High"
    strings:
        $x_30_1 = "C:\\Users\\Public\\apex\\dng_dbg.txt" ascii //weight: 30
        $x_20_2 = "v20 no elevation_service.exe" ascii //weight: 20
        $x_10_3 = "Yandex\\YandexBr%s\\elevation_serYandexBrowserBetW" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_A_2147936264_6
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.A!MTB"
        threat_id = "2147936264"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_8_1 = {48 89 85 00 09 00 00 4c 89 55 00 48 8b 45 00 48 89 85 08 09 00 00 c5 fe 6f 85 e0 08 00 00 c5 fd ef 8d 80 00 00 00 c5 fd 7f 8d 80 00 00 00 c5 f9 6f 85 00 09 00 00 c5 f8 57 85 a0 00 00 00 c5 f9 7f 85 a0 00 00 00}  //weight: 8, accuracy: High
        $x_2_2 = {41 b8 d0 04 00 00 48 8d 8d 10 04 00 00 e8 ?? ?? ?? ?? c7 85 40 04 00 00 0b 00 10 00 48 8b 05 ?? ?? ?? ?? 48 8d 95 10 04 00 00 48 8b 8d ?? ?? ?? ?? ff d0 85 c0 78 4c}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_A_2147936264_7
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.A!MTB"
        threat_id = "2147936264"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "28"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "%slcms_%08x%08lx.dll" ascii //weight: 1
        $x_2_2 = "CreateObject(\"WScript.Shell\").Run \"\"\"" ascii //weight: 2
        $x_3_3 = "last_session.txt" ascii //weight: 3
        $x_4_4 = "retry.log" ascii //weight: 4
        $x_5_5 = "/F /PID %lu /T" ascii //weight: 5
        $x_6_6 = "taskkill.exe" ascii //weight: 6
        $x_7_7 = "\" /E /MOV /XD .lcms_fw /XF *.lcms_orig lcms.cfg last_session.txt retry.log /R:1 /W:1 /NFL /NDL /NJH /NJS /nc /ns /np" ascii //weight: 7
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_AB_2147936266_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.AB!MTB"
        threat_id = "2147936266"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {41 c6 85 29 01 00 00 00 41 c6 85 28 01 00 00 00 48 8d 8c 24 00 13 00 00 e8 91 69 14 00 48 8d 8c 24 00 13 00 00 e8 77 6c 14 00 a8 01 0f 85 80 2d 00 00 48 89 17 4c 8d 05 b5 57 2c 00 48 8d 8c 24 50 06 00 00 6a 21 41 59 e8 ae 1c ff ff}  //weight: 2, accuracy: High
        $x_1_2 = "country_code" ascii //weight: 1
        $x_1_3 = "stealer" ascii //weight: 1
        $x_1_4 = "card_number_encrypted" ascii //weight: 1
        $x_1_5 = "credit_cards" ascii //weight: 1
        $x_1_6 = "ejbalbakoplchlghecdalmeeeajnimhm" ascii //weight: 1
        $x_1_7 = "fhbohimaelbohpjbbldcngcnapndodjp" ascii //weight: 1
        $x_1_8 = "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_AB_2147936266_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.AB!MTB"
        threat_id = "2147936266"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "45"
        strings_accuracy = "High"
    strings:
        $x_8_1 = "YOU_GOT_TROLLED.txt" ascii //weight: 8
        $x_3_2 = "oopsie :) your files did cardio and never came back." ascii //weight: 3
        $x_7_3 = "files haunted. no take-backs." ascii //weight: 7
        $x_4_4 = "files haunted (slow-burn, unrecoverable)" ascii //weight: 4
        $x_2_5 = "^(bc1|[13])[a-zA-HJ-NP-Z0-9]{25,60}$" ascii //weight: 2
        $x_10_6 = "files encrypted. key required." ascii //weight: 10
        $x_6_7 = "(vault present, decrypt needs password)" ascii //weight: 6
        $x_5_8 = "<FoxPbeDecrypt>b__101_0" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_B_2147936275_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.B!MTB"
        threat_id = "2147936275"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {40 0f b6 c7 6b f8 37 40 80 c7 13 45 2a c2 41 32 f8 41 8b d2 83 e2 07 45 69 c1 6d 4e c6 41 41 81 c0 39 30 00 00 b9 08 00 00 00 2b ca 40 0f b6 c7 d2 e0}  //weight: 20, accuracy: High
        $x_10_2 = {44 2a c7 41 0f b6 c1 6b c8 37 80 c1 13 44 32 c1 8b c7 83 e0 07 b9 08 00 00 00 2b c8 41 0f b6 d0 d2 e2}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_B_2147936275_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.B!MTB"
        threat_id = "2147936275"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_4_1 = "StealerDLL\\x64\\Release\\STEALERDLL.pdb" ascii //weight: 4
        $x_2_2 = "Monero\\wallets" ascii //weight: 2
        $x_2_3 = "Mozilla Thunderbird" ascii //weight: 2
        $x_1_4 = "9375CFF0413111d3B88A00104B2A6676" ascii //weight: 1
        $x_1_5 = "netsh wlan show profiles" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_UDP_2147937832_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.UDP!MTB"
        threat_id = "2147937832"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {41 55 51 9c 49 bd 8b ca 09 38 80 26 3c e1 e8 28 f6 fd ff cf}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_GF_2147938155_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.GF!MTB"
        threat_id = "2147938155"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {44 8b c1 4d 85 c9 74 22 66 66 0f 1f 84 00 00 00 00 00 48 8b 08 48 83 c0 08 48 89 0a 48 83 c2 08 49 83 e9 01 75 ec 8b 4c 24 48 41 83 e0 07 74 26 48 2b d0}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_AC_2147939484_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.AC!MTB"
        threat_id = "2147939484"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {48 83 ec 48 45 31 c0 41 b9 02 00 00 00 48 c7 c1 01 00 00 80 48 8d 15 ad 37 00 00 48 8d 44 24 38 48 89 44 24 20 ff 15 bd 77 00 00 85 c0 75 61 48 8d 05 d0 37 00 00 41 b9 01 00 00 00 45 31 c0 48 8b 4c 24 38 48 8d 15 ab 37 00 00}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_AC_2147939484_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.AC!MTB"
        threat_id = "2147939484"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_9_1 = {44 03 f8 41 33 d7 c1 c2 ?? 89 54 24 50 44 03 da 41 8b d3 33 d0 c1 c2 ?? 03 74 24 44 44 33 ce}  //weight: 9, accuracy: Low
        $x_11_2 = {d3 ea 41 8d 4c 24 fe f6 e9 41 0f b6 c8 32 d0 80 e1 ?? b0 ?? 41 88 55 fb c0 e1 ?? 8b d3 41 f6 e8}  //weight: 11, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_EN_2147941353_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.EN!MTB"
        threat_id = "2147941353"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Game Repack Install" wide //weight: 1
        $x_1_2 = {8e 39 44 b9 2a 50 47 b8 8e 39 b8 b8 2a 50 47 b8 2b 50 d0 b8 2a 50 47 b8 8e 39 45 b9 2a 50 47 b8 52 69 63 68 2b 50 47 b8}  //weight: 1, accuracy: High
        $x_1_3 = {2e 74 68 65 6d 69 64 61 00 e0 79 00 00 60 15 00 00 00 00 00 00 b2 0c}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_EH_2147942237_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.EH!MTB"
        threat_id = "2147942237"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_3_1 = {48 83 eb 05 b9 58 20 99 00 48 29 cb 50 b8 86 15 1c 00 48 01 d8 83 38 00}  //weight: 3, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_EH_2147942237_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.EH!MTB"
        threat_id = "2147942237"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {2e 74 68 65 6d 69 64 61 00 c0 76 00 00 80 18 00 00 00 00 00 00 58 0d}  //weight: 1, accuracy: High
        $x_1_2 = "DVDSetup.exe" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_SX_2147943341_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.SX!MTB"
        threat_id = "2147943341"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "Low"
    strings:
        $x_15_1 = {48 c7 44 24 68 07 00 00 00 4c 89 74 24 60 66 44 89 74 24 50 4c 8d 45 60 48 83 7d 78 08 4c 0f 43 45 60 33 d2 b9 01 00 1f 00}  //weight: 15, accuracy: High
        $x_10_2 = {48 89 03 48 83 f8 ff 74 54 33 d2 48 8b c8 ff 15 ?? ?? ?? ?? 89 06 ff c8 83 f8 fd 77 40 48 8b 0b 45 33 c9 48 89 6c 24 28 33 d2 89 6c 24 20 45 8d 41 02 ff 15 ?? ?? ?? ?? 48 89 07 48 85 c0 74 1d 45 33 c9 48 89 6c 24 20 45 33 c0 48 8b c8 41 8d 51 04}  //weight: 10, accuracy: Low
        $x_10_3 = {48 63 4f 3c b8 0b 02 00 00 44 8b 5c 0f 50 48 89 5c 24 40 48 8d 1c 0f 48 89 74 24 48 0f b7 73 06 4c 89 7c 24 20}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_NIT_2147943748_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.NIT!MTB"
        threat_id = "2147943748"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {48 8d ac 24 ?? ?? ff ff 48 81 ec ?? ?? ?? ?? 48 8b 05 43 12 02 00 48 33 c4 48 89 85 ?? ?? ?? ?? 4d 8b e0 48 8b f9 48 bb ?? ?? ?? ?? ?? ?? ?? ?? 48 3b d1 74 22 8a 02 2c 2f 3c 2d 77 0a 48 0f be c0 48 0f a3 c3 72 10 48 8b cf e8 d2 ?? ?? ?? 48 8b d0 48 3b c7 75 de}  //weight: 2, accuracy: Low
        $x_3_2 = {b8 40 41 00 00 66 c1 e3 07 b9 80 00 00 00 66 f7 d3 66 23 d9 66 0b d8 4d 85 c0 74 5f 8d 51 ae 49 8b c8 e8 17 1f 01 00 48 8b f0 48 85 c0 74 4c 48 8d 15 ?? ?? ?? ?? 48 8b c8 e8 1c 78 00 00 85 c0 74 3c 48 8d 15 ?? ?? ?? ?? 48 8b ce e8 09 78 00 00 85 c0 74 29 48 8d 15 ?? ?? ?? ?? 48 8b ce e8 f6 77 00 00 85 c0 74 16 48 8d 15 ?? ?? ?? ?? 48 8b ce e8 e3 77 00 00 85 c0 74 03 40 8a fd 48 8b 6c 24 38 0f b7 c3 48 8b 74 24 40 66 83 c8 40 40 84 ff}  //weight: 3, accuracy: Low
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_2_*))) or
            ((1 of ($x_3_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Zusy_NIT_2147943748_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.NIT!MTB"
        threat_id = "2147943748"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {48 8b 44 24 30 48 8b 4c 24 30 48 ff c9 48 89 4c 24 30 48 85 c0 74 2b 48 8b 44 24 20 48 8b 4c 24 28 0f b6 09 88 08 48 8b 44 24 20 48 ff c0 48 89 44 24 20 48 8b 44 24 28 48 ff c0 48 89 44 24 28 eb be}  //weight: 2, accuracy: High
        $x_2_2 = {48 8b 04 24 0f be 00 48 8b 0c 24 48 ff c1 48 89 0c 24 85 c0 74 0c 48 8b 44 24 20 48 89 44 24 20 eb de}  //weight: 2, accuracy: High
        $x_2_3 = {4c 8b dc 48 81 ec 88 02 00 00 48 8b 05 b7 d9 00 00 48 89 84 24 70 02 00 00 49 89 5b 10 49 89 73 18 48 8d 4c 24 50 33 d2 41 b8 04 01 00 00 49 89 7b 20 e8 c9 46 00 00 48 8d 8c 24 60 01 00 00 33 d2 41 b8 04 01 00 00 e8 b4 46 00 00 48 8d 4c 24 50 ba 04 01 00 00 ff 15 4c d8 ff ff 33 c0 48 8d 7c 24 50 48 c7 c1 ff ff ff ff 48 8d 1d 2f e3 00 00 f2 ae 48 8b 05 26 de ff ff 33 f6 48 89 47 ff 8b 05 22 de ff ff 48 8b ce 89 47 07 0f b7 05 19 de ff ff 66 89 47 0b 0f b6 05 10 de ff ff 88 47 0d}  //weight: 2, accuracy: High
        $x_1_4 = "FindFirstFile(inf)" ascii //weight: 1
        $x_1_5 = "Remove: %s success!" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_PGZD_2147944761_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.PGZD!MTB"
        threat_id = "2147944761"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {33 d2 0f 1f 80 ?? ?? ?? ?? 8a ca 80 f1 0a 88 0c 02 42 81 fa ?? ?? ?? ?? 72}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_NS_2147944940_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.NS!MTB"
        threat_id = "2147944940"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {48 8d 0d 81 2e 00 00 ff 15 c3 2a 00 00 48 8d 3d a0 2e 00 00 48 8b d7 48 8d 4d ?? e8 30 02 00 00}  //weight: 3, accuracy: Low
        $x_1_2 = {45 33 c9 48 8d 15 56 2f 00 00 33 c9 ff 15 46 2b 00 00 48 8d 4d ?? e8 65 00 00 00 4c 8b c0}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_MR_2147945445_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.MR!MTB"
        threat_id = "2147945445"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {30 01 48 8d 49 01 ff c0 3b c7 7c}  //weight: 10, accuracy: High
        $x_30_2 = {44 8b c0 b8 4f ec c4 4e 41 f7 e8 c1 fa 03 8b ca c1 e9 1f 03 d1 6b ca 1a 44 2b c1 49 63 c0 0f b6 04 38 88 44 1c 30 48 ff c3 48 83 fb 08}  //weight: 30, accuracy: High
        $x_10_3 = "EyeLoveMyMuteX" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_MR_2147945445_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.MR!MTB"
        threat_id = "2147945445"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {c6 84 24 ad 01 00 00 d3 c6 84 24 ae 01 00 00 67 c6 84 24 af 01 00 00 5b c7 84 24 b0 01 00 00 cf be 3a 46}  //weight: 10, accuracy: High
        $x_5_2 = {41 8b cb 41 8b c3 48 c1 e9 10 25 ff 00 04 00 83 e1 06 89 ?? ?? 72 05 00 48 81 c9 29 00 00 01 48 f7 d1 ?? ?? 0d 80 4f 05 00 48 ?? ?? 79 4f 05 00 3c 01}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_MR_2147945445_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.MR!MTB"
        threat_id = "2147945445"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {48 8b 15 ac 1e 0d 00 8b c2 83 e0 3f 48 8b da 48 33 1d 85 49 0d 00 8b c8 48 d3 cb b9 40 00 00 00 2b c8 48 d3 cf 48 33 fa 48 89 3d 6c 49 0d 00 33 c9}  //weight: 5, accuracy: High
        $x_10_2 = {4c 8b 15 cd 13 0d 00 41 8b ca 49 8b f2 48 33 32 83 e1 3f 4d 8b ca 48 d3 ce 4c 33 4a 08 49 8b da 48 33 5a 10 49 d3 c9 48 d3 cb 4c 3b cb}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_HMZ_2147945594_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.HMZ!MTB"
        threat_id = "2147945594"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {01 c1 0f b6 c1 8a 84 04 ?? ?? ?? ?? 48 63 8c 24 84 00 00 00 48 8b 54 24 48 30 04 0a 8b 84 24 84 00 00 00 83 c0 01 89 44 24 70 8b 05 ?? ?? ?? ?? 8d 48 ff 0f af c8 f6 c1 01 b8 17 f9 ce f2 b9 47 a4 cc 08 0f 44 c1 83 3d a6 5a 09 00 0a 0f 4c c1 44 8b 74 24 44 4d 89 ef e9}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_LMG_2147946030_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.LMG!MTB"
        threat_id = "2147946030"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_15_1 = {48 8b 44 24 20 48 63 48 04 48 8b 44 0c 68 48 f7 d8 1b d2 f7 d2 83 e2 04 0b 54 0c 30 83 e2 15 83 ca 02 89 54 0c 30 23 54 0c 34}  //weight: 15, accuracy: High
        $x_10_2 = {8b c8 c1 e9 1e 33 c8 69 c1 65 89 07 6c 03 c2 89 44 95 14 ?? ?? ?? 49 3b d0 72 e5 44 89 45 10 [0-4] 48 8d 45 10}  //weight: 10, accuracy: Low
        $x_5_3 = {f2 0f 59 05 ?? ?? ?? ?? 0f 57 c9 48 85 c0 78 ?? f2 48 0f 2a c8 eb ?? 48 8b c8 48 d1 e9 83 e0 01 48 0b c8 f2 48 0f 2a c9 f2 0f 58 c9}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_KK_2147946085_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.KK!MTB"
        threat_id = "2147946085"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {83 e1 0f 41 0f b6 04 8b 43 32 04 02 41 88 00 41 ff c1 4d 8d 40 01 49 63 c9 48 81 f9 00 54 00 00 72}  //weight: 20, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_KK_2147946085_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.KK!MTB"
        threat_id = "2147946085"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {41 30 01 45 30 51 01 45 30 41 02 41 30 51 03 49 83 c1 04 83 e9}  //weight: 20, accuracy: High
        $x_10_2 = {8a 44 0c 50 48 ff c1 41 30 01 49 ff c1 48 3b ca}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_KK_2147946085_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.KK!MTB"
        threat_id = "2147946085"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {48 8b 55 10 48 8b 45 f8 48 01 d0 44 0f b6 00 48 8b 45 28 0f b6 08 48 8b 55 18 48 8b 45 f8 48 01 d0 44 89 c2 31 ca 88 10 48 83 45 f8}  //weight: 20, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_KK_2147946085_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.KK!MTB"
        threat_id = "2147946085"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {41 0f b6 0c 11 48 83 c2 02 49 ff c8 f6 d1 88 4a fe 41 0f b6 44 12 fe f6 d0 88 42 ff}  //weight: 20, accuracy: High
        $x_10_2 = "Sevntx64.exe" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_KK_2147946085_4
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.KK!MTB"
        threat_id = "2147946085"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {8b 85 9c 01 00 00 48 98 0f b6 84 05 2a 01 00 00 84 c0}  //weight: 20, accuracy: High
        $x_10_2 = {8b 85 9c 01 00 00 48 98 0f b6 84 05 2a 01 00 00 66 0f be d0 8b 85 9c 01 00 00 48 98 66 89 94 45 e0 00 00 00 83 85 9c 01 00 00}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_KK_2147946085_5
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.KK!MTB"
        threat_id = "2147946085"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {45 8a 02 48 b8 ?? ?? ?? ?? ?? ?? ?? ?? 49 f7 e1 49 8b c1 41 c0 c0 03 48 2b c2 49 8b c9 48 d1 e8 49 ff c1 48 03 c2 48 c1 e8 04 48 6b c0 1c 48 2b c8 48 8d 05 ?? 0e 00 00 44 32 04 01 45 88 02 49 ff c2 49 83 eb 01}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_KK_2147946085_6
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.KK!MTB"
        threat_id = "2147946085"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {48 89 c1 83 e1 0f 41 0f b6 0c 09 41 32 0c 02 41 88 0c 00 48 83 c0 01 4c 39 d8}  //weight: 20, accuracy: High
        $x_10_2 = {c6 84 24 18 04 00 00 57 c6 84 24 19 04 00 00 72 c6 84 24 1a 04 00 00 69 c6 84 24 1b 04 00 00 74 c6 84 24 1c 04 00 00 65 c6 84 24 1d 04 00 00 00}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_KK_2147946085_7
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.KK!MTB"
        threat_id = "2147946085"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {48 89 c1 83 e1 0f 41 0f b6 0c 09 41 32 0c 02 41 88 0c 00 48 83 c0 01 4c 39 d8}  //weight: 20, accuracy: High
        $x_10_2 = {41 8d 52 01 44 0f b6 d2 0f b6 d2 0f b6 04 14 42 8d 0c 08 44 0f b6 c9 0f b6 c9 44 0f b6 1c 0c 44 88 1c 14 88 04 0c 02 04 14 0f b6 c0 0f b6 04 04 41 30 00 49 83 c0 01 4c 39 c3}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_KK_2147946085_8
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.KK!MTB"
        threat_id = "2147946085"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {41 89 c0 48 83 c2 02 41 d3 e8 83 e9 04 41 83 e0 0f 47 0f b7 04 41 66 44 89 42 fe 4c 39 d2}  //weight: 20, accuracy: High
        $x_10_2 = {0f b6 46 05 0f b6 56 06 0f b6 4e 02 c1 e2 10 c1 e0 08 09 d0 0f b6 56 04 c1 e1 10 09 d0 0f b6 56 07 c1 e2 18 09 d0 0f b6 56 01 48 c1 e0 20 c1 e2 08 09 ca 0f b6 0e 09 ca 0f b6 4e 03 c1 e1 18 09 ca 48 09 d0}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_KK_2147946085_9
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.KK!MTB"
        threat_id = "2147946085"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "26"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {42 8a 04 2f 88 44 24 2e 45 31 ff 44 8a 64 24 2e 41 30 ec 41 0f 98 c7 49 ff c7 48 8b 03 4c 29 f0 49 39 c7 77}  //weight: 20, accuracy: High
        $x_3_2 = "loadpe (self-hollow, no drop)" ascii //weight: 3
        $x_2_3 = "pe_stub_spawn.log" ascii //weight: 2
        $x_1_4 = "pe_stub_fail.log" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_KK_2147946085_10
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.KK!MTB"
        threat_id = "2147946085"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "get_browser_history_db" ascii //weight: 5
        $x_4_2 = "get_browser_passwords" ascii //weight: 4
        $x_3_3 = "sandbox_detected" ascii //weight: 3
        $x_2_4 = "persist_mutex_acquire" ascii //weight: 2
        $x_1_5 = "send_screenshot" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_KK_2147946085_11
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.KK!MTB"
        threat_id = "2147946085"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {48 8b 34 d0 48 d3 ce 4c 21 c6 48 33 74 d0 80 48 89 f7 48 89 f3 48 c1 e3 0c 4c 21 db 48 31 f3 48 c1 e6 04 4c 21 ce 48 c1 e7 08 4c 21 d7 48 31 f7 48 31 fb 48 89 1c d0 48 ff c2 48 83 fa 08}  //weight: 20, accuracy: High
        $x_10_2 = "inject_vssvc: vssvc candidates=" ascii //weight: 10
        $x_5_3 = "last_injected_vssvc=" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_KK_2147946085_12
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.KK!MTB"
        threat_id = "2147946085"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {c6 84 24 20 01 00 00 4d c6 84 24 21 01 00 00 69 c6 84 24 22 01 00 00 61 c6 84 24 23 01 00 00 63 c6 84 24 24 01 00 00 72 c6 84 24 25 01 00 00 6f c6 84 24 26 01 00 00 6d c6 84 24 27 01 00 00 65 c6 84 24 28 01 00 00 2e c6 84 24 29 01 00 00 64 c6 84 24 2a 01 00 00 6c c6 84 24 2b 01 00 00 6c}  //weight: 20, accuracy: High
        $x_10_2 = {b8 01 00 00 00 48 6b c0 00 48 8d 0d 36 70 02 00 0f b6 04 01 33 44 24 48 0f b6 0d 23 70 02 00 3b c1}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_KK_2147946085_13
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.KK!MTB"
        threat_id = "2147946085"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_6_1 = {f3 43 0f 6f 04 08 0f 57 c2 f3 43 0f 7f 04 08 41 8d 42 f0 f3 42 0f 6f 04 08 66 0f 6f ca 0f 57 c8 f3 42 0f 7f 0c 08 41 8b c2 f3 42 0f 6f 04 08 0f 57 c2 f3 42 0f 7f 04 08 41 8d 42 10 f3 42 0f 6f 04 08 66 0f 6f ca 0f 57 c8 f3 42 0f 7f 0c 08 41 83 c0 40 41 83 c2 40 45 3b c3}  //weight: 6, accuracy: High
        $x_10_2 = {41 8d 4a 01 45 8b ca 44 0f b6 04 19 42 0f b6 0c 13 41 80 e8 41 fe c9 49 d1 e9 c0 e1 04 41 83 c2 02 44 0a c1 45 88 04 01 8b 0f 44 3b d1 72 d1}  //weight: 10, accuracy: High
        $x_4_3 = "TuoniAgent.dll" ascii //weight: 4
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_KK_2147946085_14
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.KK!MTB"
        threat_id = "2147946085"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "cbot-v3-auth" ascii //weight: 5
        $x_4_2 = "[Debug] Another bot instance is already running. Exiting..." ascii //weight: 4
        $x_3_3 = "[DEBUG] Starting WDX (Windows Defender Exclusion) setup" ascii //weight: 3
        $x_2_4 = "[DEBUG] Starting ICMP flood attack" ascii //weight: 2
        $x_1_5 = "RTKAUS_NEWINSTANCE_MUTEX" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_KK_2147946085_15
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.KK!MTB"
        threat_id = "2147946085"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "14"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "xor_data.dat" ascii //weight: 10
        $x_4_2 = "bypass\\bypass-agent_2\\workspace\\ssvagent_multi_xor_" ascii //weight: 4
        $x_4_3 = "bypass\\bypass-agent_2\\workspace\\ssvagent_module_overload_xor_" ascii //weight: 4
        $x_4_4 = "bypass\\bypass-agent\\workspace\\ssvagent_multi_xor" ascii //weight: 4
        $x_4_5 = "bypass\\bypass-agent\\workspace\\ssvagent_classic_xor_" ascii //weight: 4
    condition:
        (filesize < 20MB) and
        (
            ((4 of ($x_4_*))) or
            ((1 of ($x_10_*) and 1 of ($x_4_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Zusy_KK_2147946085_16
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.KK!MTB"
        threat_id = "2147946085"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "Rose C2 Stealth" ascii //weight: 5
        $x_4_2 = "Global\\RoseC2AgentMtx" ascii //weight: 4
        $x_3_3 = "**New Windows Bot Connected" ascii //weight: 3
        $x_2_4 = "/api/webhooks/1541017308888178801/rRnt2WVl-gCFSkjADKwECOXQo-L--6HZr47U30gJc-lCHGihLJ_k_6W5443mKOuLDdUJ" ascii //weight: 2
        $x_1_5 = "schtasks /create /tn \"Windows Security Update\" /tr \"%s\" /sc onlogon /f" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_SXC_2147947640_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.SXC!MTB"
        threat_id = "2147947640"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {41 b9 00 00 00 00 49 89 d0 48 89 c2 b9 00 00 00 00 48 8b 05 29 8c 01 00 ff d0 b9 f4 01 00 00 48 8b 05 db 89 01 00 ff d0 48 8d 85 90 01 00 00 48 89 c1 48 8b 05 28 89 01 00 ff d0}  //weight: 3, accuracy: Low
        $x_2_2 = {48 8d 85 c0 01 00 00 41 b8 00 00 00 00 48 89 c1 48 8b 05 46 8e 01 00 ff d0 48 8d 45 b0 ba 06 00 00 00 48 89 c1 48 8b 05 f1 8e 01 00 ff d0}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_AUK_2147947895_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.AUK!MTB"
        threat_id = "2147947895"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {4b 41 59 28 b5 2f fd 00 88 c4 cc 01 1a d4 5d 72}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_AHG_2147948330_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.AHG!MTB"
        threat_id = "2147948330"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {0f b6 b4 18 ea 01 00 00 40 c0 ee 04 40 0f b6 f6 48 8d 3d b9 66 05 00 0f b6 34 37 48 81 fa 0b 02 00 00 0f 83}  //weight: 3, accuracy: High
        $x_2_2 = {48 89 c1 48 b8 89 ?? ?? ?? ?? ?? ?? ?? 48 89 d6 48 f7 ea 48 01 f2 48 c1 fa 03 48 c1 fe 3f 48 29 f2 48 ff c2 48 89 c8 48 89 d1}  //weight: 2, accuracy: Low
        $x_2_3 = {48 89 c6 48 b8 89 ?? ?? ?? ?? ?? ?? ?? 49 89 d0 48 f7 ef 4c 8d 0c 3a 49 c1 f9 03 48 c1 ff 3f 49 29 f9 49 8d 79 01 48 89 f0 4c 89 c2 48 89 fe}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_3_*) and 1 of ($x_2_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Zusy_AHI_2147948335_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.AHI!MTB"
        threat_id = "2147948335"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "18"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {66 89 84 24 a6 01 00 00 c6 84 24 a8 01 00 00 88 c6 84 24 a9 01 00 00 95 c6 84 24 aa 01 00 00 7d c6 84 24 ab 01 00 00 86 c6 84 24 ac 01 00 00 7d c6 84 24 ad 01 00 00 d3 c6 84 24 ae 01 00 00 67 c6 84 24 af 01 00 00 5b}  //weight: 10, accuracy: High
        $x_5_2 = {c6 84 24 28 01 00 00 85 c6 84 24 29 01 00 00 60 c6 84 24 2a 01 00 00 e4 c6 84 24 2b 01 00 00 b2 c6 84 24 2c 01 00 00 03 c6 84 24 2d 01 00 00 a9 c6 84 24 2e 01 00 00 7a c6 84 24 2f 01 00 00 8b c7 84 24 30 01 00 00 1e 86 96 f3}  //weight: 5, accuracy: High
        $x_3_3 = "[+] Decrypted AES Key (hex)" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_SXG_2147948336_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.SXG!MTB"
        threat_id = "2147948336"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {48 63 47 3c 48 8b 4c 24 58 48 03 c3 4c 89 64 24 20 44 8b 84 38 ?? ?? ?? ?? 8b 94 38 ?? ?? ?? ?? 4c 03 c7 44 8b 8c 38 ?? ?? ?? ?? 49 03 d6 41 ff d7 0f b7 45 06 ff c6 48 83 c3 28 3b f0 7c}  //weight: 5, accuracy: Low
        $x_3_2 = {48 89 5c 24 20 41 ff d7 8b 45 28 48 8d 54 24 ?? 48 8b 4c 24 ?? 49 03 c6 48 89 84 24 ?? ?? ?? ?? 41 ff d5 48 8b 4c 24 ?? ff 54 24}  //weight: 3, accuracy: Low
        $x_2_3 = {f3 0f 7f 45 af 66 44 89 6d 9f 48 8d 55 e7 4c 8b 55 e7 4c 8b 5d ff 49 83 fb 10 49 0f 43 d2 48 c7 c3 ff ff ff ff 4c 8b 4d f7 4d 85 c9 74 2f}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_KAB_2147948348_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.KAB!MTB"
        threat_id = "2147948348"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "25"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {0f b6 c1 41 33 c0 69 c8 93 01 00 01 8b c1 c1 e8 0d 33 c1 69 c8 95 e9 d1 5b 44 8b c1 41 c1 e8 0f 44 33 c1 45 84 c9 75}  //weight: 10, accuracy: High
        $x_8_2 = {b8 4f ec c4 4e 41 f7 e8 c1 fa 04 8b c2 c1 e8 1f 03 d0 0f b7 c2 6b c8 34 41 0f b7 c0 66 2b c1 66 83 c0 38 66 41 31 01 41 ff c0 4d 8d 49 02 41 81 f8}  //weight: 8, accuracy: High
        $x_7_3 = {66 2b c1 66 83 c0 38 66 41 31 01 41 ff c0 4d 8d 49 02 41 81 f8}  //weight: 7, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_LM_2147948580_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.LM!MTB"
        threat_id = "2147948580"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {80 30 a1 48 89 c0 48 83 c0 01 48 39 c8 75 ?? 4d 87 db 4d 8d 6d 00 f3 41 0f 6f 09 b8 f0 f0 f0 f0 4d 8d 41 10}  //weight: 10, accuracy: Low
        $x_20_2 = {0f b6 02 d0 c8 48 89 c0 88 02 4d 8d 12 4d 89 d2 4d 8d 12 48 83 c2 01 48 39 ca 75 e4 49 8b 41 2a 49 89 41 0a 41 0f b7 41 32 66 41 89 41 12 48 89 ff 4d 89 c9}  //weight: 20, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_KAD_2147950798_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.KAD!MTB"
        threat_id = "2147950798"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {48 89 4c 24 40 48 8b 5a ?? 48 89 5c 24 48 48 8b 72 ?? 48 89 74 24 30 48 8b 7a ?? 48 89 7c 24 38 48 8b 52 ?? 48 89 54 24 28 b8}  //weight: 20, accuracy: Low
        $x_10_2 = {0f b6 54 0c 76 83 f2 ?? 88 14 08 48 ff c1 66 90 48 83 f9}  //weight: 10, accuracy: Low
        $x_5_3 = "main.obfuscateCommand" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_AHJ_2147951394_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.AHJ!MTB"
        threat_id = "2147951394"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {48 0f af c2 8b 0c 01 89 4d e4 48 8b 4d b8 b8 05 00 00 00 48 98 ba 08 00 00 00 48 63 d2 48 0f af c2 8b 4c 01}  //weight: 20, accuracy: High
        $x_30_2 = {48 63 d2 48 0f af c2 0f b7 0c 01 89 8d 4c ff ff ff 8b 8d 4c ff ff ff c1 f9 0c 0f b7 c9 89 8d 48 ff ff ff 8b 8d 4c ff ff ff}  //weight: 30, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_AE_2147951446_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.AE!MTB"
        threat_id = "2147951446"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {89 da 30 c2 89 d9 08 c1 80 f1 01 08 d1 80 f1 01 20 d0 20 da 89 c3 80 f3 01 30 d0 80 f2 01 08 da}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_PGZC_2147951847_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.PGZC!MTB"
        threat_id = "2147951847"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {68 74 74 70 3a 2f 2f 31 39 35 2e 36 36 2e 32 37 2e 37 37 3a 35 35 35 34 2f ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? 5f 62 6f 75 6e 64 5f 62 75 69 6c 64 2e 65 78 65}  //weight: 3, accuracy: Low
        $x_3_2 = {68 74 74 70 3a 2f 2f 39 31 2e 31 30 38 2e 32 34 31 2e 38 30 3a 35 35 35 34 2f ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? 5f 62 6f 75 6e 64 5f 62 75 69 6c 64 2e 65 78 65}  //weight: 3, accuracy: Low
        $x_2_3 = "tjgajdjrg.exe" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((2 of ($x_3_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Zusy_PGK_2147951956_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.PGK!MTB"
        threat_id = "2147951956"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = "tjgajdjrg.exe" ascii //weight: 5
        $x_10_2 = {68 74 74 70 [0-1] 3a 2f 2f [0-48] 2f [0-32] 5f [0-32] 2e 65 78 65}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_SXJ_2147952288_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.SXJ!MTB"
        threat_id = "2147952288"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {88 45 7c 48 8d 45 70 f3 0f 7f 85 80 00 00 00 48 89 45 10 f2 0f 10 05 ?? ?? ?? ?? 66 44 89 65 7e f2 0f 11 45 70 44 88 65 7d}  //weight: 3, accuracy: Low
        $x_2_2 = {48 8b 4d 28 48 83 f9 ?? 4c 89 64 24 ?? 4c 8d 45 10 4c 0f 47 45 ?? 48 8d 95 ?? ?? ?? ?? 48 83 bd c8 ?? ?? ?? ?? 48 0f 47 95}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_SXK_2147952415_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.SXK!MTB"
        threat_id = "2147952415"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {4c 8d 45 f0 48 83 f9 ?? 4c 0f 47 45 f0 48 83 7f 18 ?? 76 03 48 8b 3f 4c 89 64 24 ?? 45 33 c9 48 8b d7 33 c9 e8}  //weight: 6, accuracy: Low
        $x_4_2 = {4c 89 bc 24 10 15 00 00 4c 8d 65 80 4c 0f 47 65 80 4d 8d 7d 4c 0f 57 c0 0f 57 c9 0f 11 44 24 60}  //weight: 4, accuracy: High
        $x_1_3 = "nbgtpasrg.exe" ascii //weight: 1
        $x_1_4 = "crypted_build.exe" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_MK_2147952544_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.MK!MTB"
        threat_id = "2147952544"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "Low"
    strings:
        $x_35_1 = {8b 0e 89 d8 31 d2 f7 71 f4 89 34 24 89 55 e0 ?? ?? ?? ?? ?? 8b 06 8b 55 e0 8a 04 10 8b 55 10 32 04 1a 88 04 1f 43}  //weight: 35, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_MK_2147952544_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.MK!MTB"
        threat_id = "2147952544"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {0f b6 04 3a 48 ff c2 49 0f af ca 48 03 c8 49 3b d0}  //weight: 20, accuracy: High
        $x_15_2 = {8b c2 ff c2 41 0f b7 0c 43 41 33 c8 44 69 c1 93 01 00 01 41 3b d1 72}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_MK_2147952544_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.MK!MTB"
        threat_id = "2147952544"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {49 b9 cb 96 8d 68 6c 5b d7 35 49 83 c1 4d 4d 89 e2 49 29 da 4d 01 ca 49 31 ca 0f 57 d2 42 0f 11 14 10}  //weight: 20, accuracy: High
        $x_15_2 = {4f 8b 04 c8 49 8b 80 f0 00 00 00 31 c8 45 01 e6 41 31 c6 41 0f b7 de 48 89 da}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_MK_2147952544_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.MK!MTB"
        threat_id = "2147952544"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_15_1 = "VulnerableDriverBlocklistEnable" ascii //weight: 15
        $x_10_2 = "DisableBehaviorMonitoring" ascii //weight: 10
        $x_5_3 = "DisableOnAccessProtection" ascii //weight: 5
        $x_3_4 = "DisableBlockAtFirstSeen" ascii //weight: 3
        $x_2_5 = "Global\\krita_elevated" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_MK_2147952544_4
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.MK!MTB"
        threat_id = "2147952544"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "25"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = "BlAHgAZQAiACAAaAB0AHQAcABzADoALwAvAGcAaQB0AGgAdQBiAC4AYwBvAG0ALwB0AHMAZw" ascii //weight: 20
        $x_5_2 = {48 89 54 24 50 48 c7 44 24 68 0f 00 00 00 48 8d ?? ?? ?? ?? ?? 48 89 54 24 60 48 c7 44 24 78 f8 03}  //weight: 5, accuracy: Low
        $x_5_3 = {48 8b 6d 00 48 c7 44 24 48 0a 00 00 00 48 8d ?? ?? ?? ?? ?? 48 89 54 24 40 48 c7 44 24 58 0c}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_20_*) and 1 of ($x_5_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Zusy_MKA_2147952621_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.MKA!MTB"
        threat_id = "2147952621"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "25"
        strings_accuracy = "High"
    strings:
        $x_25_1 = {48 89 44 24 40 0f 57 c0 0f 11 03 48 89 73 10 48 c7 43 18 0f 00 00 00 c6 03 00 c7 44 24 30 01}  //weight: 25, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_MKA_2147952621_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.MKA!MTB"
        threat_id = "2147952621"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {0f b6 4c 05 d7 48 8d 14 18 30 0c 17 48 ff c0 49 3b c0}  //weight: 20, accuracy: High
        $x_15_2 = {f3 0f 7e 44 05 d7 48 8d 0c 18 f3 0f 7e 0c 0f 48 83 c0 08 0f 57 c8 66 0f d6 0c 0f 48 3b c2 72 e0}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_AF_2147952701_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.AF!MTB"
        threat_id = "2147952701"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {48 8b c2 48 8d 49 ?? 83 e0 ?? 48 ff c2 42 0f b6 04 00 41 32 44 0e ?? 88 41 ?? 48 83 ef 01 75}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_AF_2147952701_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.AF!MTB"
        threat_id = "2147952701"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {48 8b 6d 00 0f 11 84 24 ?? 00 00 00 48 c7 84 24 a0 00 00 00 00 00 00 00 c7 84 24 c0 00 00 00 68 00 00 00 48 c7 04 24 00 00 00 00 48 8d ?? ?? ?? ?? ?? 48 89}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_AG_2147952702_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.AG!MTB"
        threat_id = "2147952702"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {48 89 d0 48 c1 c0 06 48 31 d0 48 89 c2 48 c1 ea 19 48 31 c2 48 89 d0 48 d1 c0 48 31 d0 48 c7 c2 ?? ?? ?? ?? 48 29 c2 48 89 d0 48 d1 c0 31 d0}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_LMO_2147953644_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.LMO!MTB"
        threat_id = "2147953644"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {48 8b c3 83 e0 1f 42 0f b6 14 30 32 14 1f 0f be cb 44 6b c1 bb 41 32 d0 80 f2 ?? 48 8b ce e8}  //weight: 20, accuracy: Low
        $x_10_2 = "Release\\sessionuserhost" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_PGZI_2147953959_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.PGZI!MTB"
        threat_id = "2147953959"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {68 00 74 74 70 00 3a 00 2f 00 2f 00 31 00 37 00 36 00 2e 00 34 00 36 00 2e 00 31 00 35 00 32 00 2e 00 36 00 32 00 3a 00 35 00 38 00 35 00 38 00 2f 00 [0-47] 2e 00 65 00 78 00 65 00}  //weight: 5, accuracy: Low
        $x_5_2 = {68 74 74 70 3a 2f 2f 31 37 36 2e 34 36 2e 31 35 32 2e 36 32 3a 35 38 35 38 2f [0-47] 2e 65 78 65}  //weight: 5, accuracy: Low
        $x_5_3 = {68 00 74 74 70 00 3a 00 2f 00 2f 00 39 00 31 00 2e 00 31 00 30 00 38 00 2e 00 32 00 34 00 31 00 2e 00 38 00 30 00 3a 00 35 00 35 00 35 00 34 00 2f 00 [0-47] 2e 00 65 00 78 00 65 00}  //weight: 5, accuracy: Low
        $x_5_4 = {68 74 74 70 3a 2f 2f 39 31 2e 31 30 38 2e 32 34 31 2e 38 30 3a 35 35 35 34 2f [0-47] 2e 65 78 65}  //weight: 5, accuracy: Low
        $x_1_5 = "nbgtpasrg.exe" ascii //weight: 1
        $x_1_6 = "tjgajdjrg.exe" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_5_*) and 1 of ($x_1_*))) or
            ((2 of ($x_5_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Zusy_PGZI_2147953959_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.PGZI!MTB"
        threat_id = "2147953959"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {0b 02 0e 32 00 38 00 00 00 4c 00 00 00 00 00 00 2c 3b 00 00 00 10 00 00 00 00 00 40 01 00 00 00 00 10 00 00 00 02 00 00 06 00 00 00 00 00 00 00 06 00 00 00 00 00 00 00 00 e0 00 00 00 04 00 00 00 00 00 00 03 00 60 81}  //weight: 5, accuracy: High
        $x_5_2 = {2e 74 65 78 74 00 00 00 02 36 00 00 00 10 00 00 00 38 00 00 00 04 00 00 00 00 00 00 00 00 00 00 00 00 00 00 20 00 00 60 2e 72 64 61 74 61 00 00 0c 40 00 00 00 50 00 00 00 42 00 00 00 3c 00 00 00 00 00 00 00 00 00 00 00 00 00 00 40 00 00 40 2e 64 61 74 61}  //weight: 5, accuracy: High
        $x_5_3 = {57 45 4c 43 00 00 00 00 59 4f 55 20 41 52 45 20 57 45 4c 43 4f 4d 45 2c 20 59 4f 55 52 20 43 4f 4d 50 55 54 45 52 20 49 53 20 44 4f 4e 45 20 46 4f 52 2e 20 47 4f 4f 44 42 59 45 2e 00 00 00 00 6e 6f 74 65 70 61 64 2e 65 78 65 00 6f 70 65 6e}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_MKB_2147954292_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.MKB!MTB"
        threat_id = "2147954292"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_30_1 = {0f b7 d0 66 c1 ea 0c 25 ff 0f 00 00 41 8b 08 48 03 c3 48 03 c8 66 83 fa 0a 75 05 4c 01 11 eb 09 66 83 fa 03 75 03 44 01 11}  //weight: 30, accuracy: High
        $x_3_2 = "Write shellcode failed" ascii //weight: 3
        $x_2_3 = "Shellcode alloc failed" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_MKB_2147954292_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.MKB!MTB"
        threat_id = "2147954292"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "25"
        strings_accuracy = "High"
    strings:
        $x_15_1 = {31 e9 0f 94 c1 0f 95 c2 83 f8 0a 0f 9c c3 83 f8 09 0f 9f c0 20 c1 08 d0 20 d3 08 cb 89 da 30 c2}  //weight: 15, accuracy: High
        $x_15_2 = {89 c1 30 d1 41 b3 01 20 c2 08 ca 44 30 d9 89 c8 30 d0 08 d1 44 30 d9 08 c1}  //weight: 15, accuracy: High
        $x_10_3 = {0f 94 c0 0f 95 c1 44 20 c0 41 08 c8 41 20 c9 41 08 c1 44 89 c8 44 30 c0 45 84 c9}  //weight: 10, accuracy: High
        $x_10_4 = {89 c3 41 b1 01 44 30 cb 89 da 20 c2 89 d9 20 d1 30 da 08 ca 89 d1}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_15_*) and 1 of ($x_10_*))) or
            ((2 of ($x_15_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Zusy_AH_2147954454_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.AH!MTB"
        threat_id = "2147954454"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {48 89 ce 48 0f af ca 48 89 d7 48 31 f2 48 01 ca 48 89 f9 48 09 f7 49 89 c8 49 21 f0 49 31 f8 49 85 d0 ?? ?? 48 89 4c 24 18 48 89 ca 48 83}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_AH_2147954454_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.AH!MTB"
        threat_id = "2147954454"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {d3 ca f7 da d3 ca b9 ?? ?? ?? ?? 44 29 c9 d3 c2 89 c1 d3 ca 81 f2 ?? ?? ?? ?? 0f ca d3 ca}  //weight: 30, accuracy: Low
        $x_20_2 = {f7 d0 d3 c8 48 63 c8 8b 44 8d 00 0f c8 ff c9 d3 c8 f7 d0 d3 c8 ff c0}  //weight: 20, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_AH_2147954454_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.AH!MTB"
        threat_id = "2147954454"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "100"
        strings_accuracy = "Low"
    strings:
        $x_40_1 = {48 39 ca 75 ?? 48 8b ?? 24 [0-5] c1 e8 10 49 83 c1 01 44 31 c0 42 88 04 11 48 8d 4a 01 48 83 fa 0c 75}  //weight: 40, accuracy: Low
        $x_30_2 = "httpdebuggerpro.exe" ascii //weight: 30
        $x_20_3 = "de4dot.exe" ascii //weight: 20
        $x_10_4 = "SYSTEM\\CurrentControlSet\\Services\\VBoxGuest" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_KAG_2147954465_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.KAG!MTB"
        threat_id = "2147954465"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {8b c8 c1 e9 1e 33 c8 69 c1 ?? ?? ?? ?? 03 c2 89 84 95 64 01 00 00 48 ff c2 49 3b d0}  //weight: 20, accuracy: Low
        $x_10_2 = "wctEE5D.tmp" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_PGLY_2147954628_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.PGLY!MTB"
        threat_id = "2147954628"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {44 20 d3 08 d3 89 ca 44 30 c2 08 d0 44 20 ca 44 20 d1 08 d1 30 d9 44 30 c0 08 c8 88 04 3e 48 8d 35 ?? ?? ?? ?? 44 8b 7d}  //weight: 5, accuracy: Low
        $x_5_2 = {8f e8 f7 a8 6a 7d bf f9 bb 6b e9 6a c4 11 c1 7a db c1 9f ef c7 03 ea f2 43 89 69 4a e0 7e 5e 0a 5f 7f e8 75 35 ea 52 13 f4 67 2f 28 04 99 06 c6 c9 5e 6d bc}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win64_Zusy_LMR_2147954914_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.LMR!MTB"
        threat_id = "2147954914"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {8b 45 dc 89 d7 8b 55 e0 0f b6 34 3e 09 f2 21 d1 09 c8 88 c2 8b 45 e8 8b 4d e4 88 14 08 8b 45 e4 83 c0 01 89 45 e4}  //weight: 20, accuracy: High
        $x_10_2 = {0f b6 04 08 89 45 cc 8b 4d 0c 8b 45 e4 31 d2 f7 ?? ?? 8b 45 cc 0f b6 0c 11 31 c8 89 45 d0 8b 45 ec 8b 4d e4 0f b6 0c 08 8b 45 0c 89 45 d4 8b 45 e4}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_KAH_2147955790_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.KAH!MTB"
        threat_id = "2147955790"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {20 da 08 ca 89 d9 20 c1 30 c3 08 cb 89 d9 30 d1 84 db}  //weight: 20, accuracy: High
        $x_10_2 = {0f af d0 89 d0 44 31 e8 89 ?? ?? ?? ?? 83 e2 01 09 ?? 31 d0 85 d0}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_KAM_2147955794_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.KAM!MTB"
        threat_id = "2147955794"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {0f af c3 c1 c8 05 8b d0 33 d1 8b cf 33 fe 41 8b f2 d3 ca 8b c8}  //weight: 20, accuracy: High
        $x_10_2 = {41 c1 c8 05 41 0f af d3 41 8b c8 c1 ca 05 d3 c0 8b ca 33 c2 41 d3 c1 45 33 c8}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_LMP_2147955979_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.LMP!MTB"
        threat_id = "2147955979"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {6a b7 58 d3 f8 30 44 0d 1c 41 83 f9 03}  //weight: 5, accuracy: High
        $x_10_2 = {8a 02 34 4d 88 01 8a 42 01 34 26 88 41 01 8a 42 02 34 13 88 41 02 8a 42 03 34 09 88 41 03 8a 42 04 34 04 88 41 04 8a 42 05 34 02 88 41 05 8a 42 06 34 01 88 41 06 8b c1}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_ATR_2147956122_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.ATR!MTB"
        threat_id = "2147956122"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {8b c1 99 8b c8 8d 47 ?? 33 ca 2b ca 80 f9 ?? 0f 45 c7 46}  //weight: 3, accuracy: Low
        $x_2_2 = {09 f0 09 f8 8b 4c 24 ?? 89 04 a9 bf}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_PST_2147956719_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.PST!MTB"
        threat_id = "2147956719"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {48 ff c3 f7 e9 03 d1 c1 fa 08 8b c2 c1 e8 1f 03 d0 b8 67 66 66 66 69 d2 c8 01 00 00 2b ca 41 f7 eb 80 c1 36 43 30 0c 08 c1 fa 02 41 8b cb 8b c2 c1 e8 1f}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_ARR_2147956891_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.ARR!MTB"
        threat_id = "2147956891"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_8_1 = "Proyecto1" ascii //weight: 8
        $x_10_2 = {00 4f 70 65 6e 48 74 6d 6c}  //weight: 10, accuracy: High
        $x_2_3 = {00 2b 33 71 b5 02 00 00 00}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_ARR_2147956891_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.ARR!MTB"
        threat_id = "2147956891"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_12_1 = {8a 04 0a 34 ?? 88 01 49 03 cf 4d 2b c7 75}  //weight: 12, accuracy: Low
        $x_8_2 = {8a 04 0f 34 ?? 88 01 48 ff c1 48 ff ca}  //weight: 8, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_ARR_2147956891_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.ARR!MTB"
        threat_id = "2147956891"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_11_1 = {0f b6 44 24 60 32 c8 88 8c 15 ?? ?? ?? ?? 48 ff c2 48 83 fa}  //weight: 11, accuracy: Low
        $x_9_2 = {0f b6 54 24 30 0f b6 4c 24 31 32 d1 88 54 04 3c 48 ff c0 48 83 f8}  //weight: 9, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_ARR_2147956891_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.ARR!MTB"
        threat_id = "2147956891"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {66 0f 46 c8 41 c1 e0 ?? 66 41 89 09 4d 8d 49 ?? 49 ff ca 75}  //weight: 5, accuracy: Low
        $x_15_2 = {0f b6 c8 41 8b 00 d3 c8 41 33 c3 2b c2 41 89 00 4d 8d 40}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_ARR_2147956891_4
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.ARR!MTB"
        threat_id = "2147956891"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_15_1 = {0b 07 2c 11 07 8e 2c 0d 16 0a 08 07 28 ?? ?? ?? ?? 14 0b 2b 19 06 1b 2f 04 06 17 58 0a 1f 0f 06 5a 6c}  //weight: 15, accuracy: Low
        $x_5_2 = {2b 07 08 07 28 ?? ?? ?? ?? de 18 26 de 15}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_ARR_2147956891_5
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.ARR!MTB"
        threat_id = "2147956891"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_11_1 = {41 ff c0 42 32 04 0a 88 44 14 50 48 8d 52 01 8b 8d 54 ?? ?? ?? 44 3b c1 7c}  //weight: 11, accuracy: Low
        $x_9_2 = {ff c2 32 84 31 ?? ?? ?? ?? 88 44 0c 20 48 8d 49 01 44 8b 85 ?? ?? ?? ?? 41 3b d0 7c}  //weight: 9, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_ARR_2147956891_6
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.ARR!MTB"
        threat_id = "2147956891"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_11_1 = {88 c2 80 e2 ff 41 20 cb 45 88 c1 41 80 e1 ?? 41 20 ca 44 08 da 45 08 d1 44 30 ca 44 08 c0 34 ff 80 c9 ?? 20 c8 08 c2}  //weight: 11, accuracy: Low
        $x_9_2 = {45 31 c0 41 83 e8 01 89 ca 44 ?? c2 0f af ca 83 e1}  //weight: 9, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_ARR_2147956891_7
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.ARR!MTB"
        threat_id = "2147956891"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_13_1 = {45 89 c2 41 c0 e2 ?? 48 ff c2 45 89 c8 45 08 d0 f6 c1 01 b1}  //weight: 13, accuracy: Low
        $x_5_2 = {49 01 d8 48 01 da 4c 89 f9 4d 89 e9 e8 ?? ?? ?? ?? 4c 89 f9 4c 89 f2 49 89 f8 4d 89 e9}  //weight: 5, accuracy: Low
        $x_2_3 = "$Trigger_var = New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 2);" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_ARR_2147956891_8
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.ARR!MTB"
        threat_id = "2147956891"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {8b c2 46 31 04 08 83 c2 04 4c 8b 4c 24 40 3b d1 72}  //weight: 10, accuracy: High
        $x_6_2 = "[INIT] Self-delete scheduled. Exiting." ascii //weight: 6
        $x_4_3 = "[NET] CMD_RE_DETECT_BROWSERS received." ascii //weight: 4
        $x_7_4 = "[VNC] WindowCapturer: init OK (%dx%d), HWND=%p." ascii //weight: 7
        $x_3_5 = "[VNC] Ghost appeared" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_ARR_2147956891_9
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.ARR!MTB"
        threat_id = "2147956891"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {4c 8b 04 11 4d 89 c1 49 f7 d1 49 c1 e9 ?? 49 c1 e8 ?? 4d 09 c8 4d 21 d0 4c 01 c0 48 83 c2 ?? 49 39 d3}  //weight: 3, accuracy: Low
        $x_4_2 = {45 31 db 42 80 3c 12 ?? 41 0f 9d c3 4d 01 d9 49 ff c2 4c 39 d1 75}  //weight: 4, accuracy: Low
        $x_7_3 = "[*] Code Injection DetectionInline Hooks DetectedIAT Hooks DetectedCreateRemoteThread DetectionSetWindowsHookEx" ascii //weight: 7
        $x_6_4 = "DetectionProcess Hollowing Detection" ascii //weight: 6
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_GMT_2147956898_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.GMT!MTB"
        threat_id = "2147956898"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {45 33 c0 8b 4b 1c 49 03 c2 49 03 ca 42 0f b7 14 48 41 b9 00 80 00 00 8b 04 91 49 8b d4 49 03 c2 49 8b cf ff d0}  //weight: 5, accuracy: High
        $x_5_2 = {02 00 1c b8 02 00 23 b8 02 00 2a b8 02 00 31 b8 02 00 38 b8 02 00}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_MKC_2147957715_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.MKC!MTB"
        threat_id = "2147957715"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "25"
        strings_accuracy = "Low"
    strings:
        $x_15_1 = {41 f7 e0 c1 ea ?? 6b c2 ?? 2b c8 48 63 c1 41 8b c8 83 e1 ?? 42 0f b6 84 ?? ?? ?? ?? 00 42 32 84}  //weight: 15, accuracy: Low
        $x_10_2 = {48 33 c1 4c 31 bd ?? ?? 00 00 48 8d 8d ?? ?? 00 00 48 31 b5 ?? ?? 00 00 4c 31 b5 ?? ?? 00 00 4c 31 ad ?? ?? 00 00 48 31 bd ?? ?? 00 00 48 89 85}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_AHE_2147957813_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.AHE!MTB"
        threat_id = "2147957813"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "151"
        strings_accuracy = "High"
    strings:
        $x_100_1 = {48 8d 44 24 50 45 31 c9 45 31 c0 48 89 44 24 48 48 8d 44 24 70 48 89 da 31 c9 48 89 44 24 40 48 c7 44 24 38 00 00 00 00 48 c7 44 24 30 00 00 00 00 c7 44 24 28 00 00 00 08 c7 44 24 20 00 00 00 00 ff 15}  //weight: 100, accuracy: High
        $x_50_2 = "powershell  -c \"$n=[System.Linq.Enumerable]::First([char[]](10));irm" ascii //weight: 50
        $x_1_3 = "event-sdata-microsoft.com" ascii //weight: 1
        $x_1_4 = "loginlive-microsoft.org" ascii //weight: 1
        $x_1_5 = "event-time-microsoft.org" ascii //weight: 1
        $x_1_6 = "event-sda-ta-microsoft.live" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_100_*) and 1 of ($x_50_*) and 1 of ($x_1_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Zusy_PBK_2147958772_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.PBK!MTB"
        threat_id = "2147958772"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {ac 30 d0 48 c1 c2 ?? aa e2}  //weight: 2, accuracy: Low
        $x_2_2 = {ac d0 c8 2c ?? 34 ?? aa e2}  //weight: 2, accuracy: Low
        $x_2_3 = {4c 89 c2 ac c0 c8 ?? 30 d0 aa 48 c1 ca ?? e2}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_SLWF_2147958800_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.SLWF!MTB"
        threat_id = "2147958800"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {4c 89 74 24 28 45 33 c9 45 33 c0 c7 44 24 20 00 01 00 84 48 8b d3 48 8b c8 ff 15 ?? ?? 04 00 48 8b d8 48 85 c0 75 10 48 8b cf ff 15 ?? ?? 04 00 33 c0 e9 fd 00 00 00}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_SXM_2147959318_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.SXM!MTB"
        threat_id = "2147959318"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {48 8d 44 24 30 4c 89 64 24 50 4c 8b cf 4c 89 6c 24 58 0f 57 44 24 50 66 0f 7f 44 24 30 44 89}  //weight: 10, accuracy: High
        $x_5_2 = {c7 44 24 60 02 00 00 00 4c 89 7c 24 58 48 8b 4d 38 48 89 4c 24 50 4c 89 7c 24 48 4c 89 7c 24 40 89 54 24 38 44 89 4c 24 30 44 89 54 24 28 44 89 5c 24 20}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_AHP_2147960661_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.AHP!MTB"
        threat_id = "2147960661"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {45 0f b6 14 10 47 32 54 0b 01 4d 8d 41 02 41 c0 c2 ?? 47 88 54 0b 01 83 c0 ?? 83 e0 ?? 4d 89 c1 4c 39 c1 75}  //weight: 30, accuracy: Low
        $x_20_2 = {49 09 db 49 c1 e5 ?? 4d 09 dd 41 c1 e6 ?? 4d 09 ee 48 8b 55 e8 c1 e2 ?? 4c 09 f2 41 c1 e2 ?? 49 09 d2}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_ABZS_2147961968_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.ABZS!MTB"
        threat_id = "2147961968"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "DisableAntiSpyware" ascii //weight: 1
        $x_1_2 = "DisableAntiVirus" ascii //weight: 1
        $x_1_3 = "DisableTaskMgr" ascii //weight: 1
        $x_1_4 = "Fuck you, asshole." ascii //weight: 1
        $x_1_5 = "If you don't know what you're doing, delete the virus or click" ascii //weight: 1
        $x_1_6 = "ill make a lot of noise and delete your boot and system files" ascii //weight: 1
        $x_1_7 = "Please confirm your behavior. This is your last chance" ascii //weight: 1
        $x_1_8 = "Hahaha, idiot, your computer was destroyed, right?" ascii //weight: 1
        $x_1_9 = "This virus will cause you great trouble" ascii //weight: 1
        $x_1_10 = "hahaha,Say goodbye to your computer" ascii //weight: 1
        $x_1_11 = "DisableRegistryTools" ascii //weight: 1
        $x_1_12 = "Release\\PC Simulator3.0.pdb" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_KKD_2147962098_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.KKD!MTB"
        threat_id = "2147962098"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {80 f2 41 41 88 10 4d 8d 40 01 41 0f b6 10 84 d2}  //weight: 20, accuracy: High
        $x_10_2 = {44 8b c8 41 c1 e9 1e 44 33 c8 41 69 c1 65 89 07 6c 41 03 c0 42 89 44 84 24 49 ff c0 49 81 f8 70 02 00 00 72 db}  //weight: 10, accuracy: High
        $x_5_3 = "cmd.exe /c ping -n 2 127.0.0.1>nul" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_KKD_2147962098_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.KKD!MTB"
        threat_id = "2147962098"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "PongBot" ascii //weight: 5
        $x_4_2 = "C:\\Users\\%USERNAME%\\victim_id.txt" ascii //weight: 4
        $x_3_3 = "/api/v9/channels/%s/messages" ascii //weight: 3
        $x_2_4 = "Authorization: Bot %s" ascii //weight: 2
        $x_1_5 = "1496188990619914370" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_AHB_2147962335_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.AHB!MTB"
        threat_id = "2147962335"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {0f 57 c8 f3 0f 7f 4c 0f ?? f3 0f 6f 44 0f ?? 66 0f 6f ca 0f 57 c8 f3 0f 7f 4c 0f ?? 48 83 c1 ?? 48 3b c8 72}  //weight: 30, accuracy: Low
        $x_20_2 = "LoadRealLibcurl: SUCCESS - DLL loaded" ascii //weight: 20
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_KKA_2147962592_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.KKA!MTB"
        threat_id = "2147962592"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {c0 e2 04 44 00 da 88 14 06 48 ff c0 83 c1 03 49 39 c0}  //weight: 20, accuracy: High
        $x_10_2 = "payload_temp.dll" ascii //weight: 10
        $x_5_3 = "_payload_init" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_KKB_2147963162_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.KKB!MTB"
        threat_id = "2147963162"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {8b 4c 24 24 [0-5] 4c 24 24 69 c9 [0-20] 31 c8 8b 4c 24 24 85 c9}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_KKB_2147963162_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.KKB!MTB"
        threat_id = "2147963162"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "26"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {31 c1 48 8b 55 e0 48 8b 45 f0 48 01 d0 89 ca 88 10 8b 45 fc d1 f8 89 c2 8b 45 fc c1 e0 1f 09 d0 89 45 fc 48 83 45 f0 01}  //weight: 20, accuracy: High
        $x_3_2 = "_Z14DecryptPayloadPhyPKc" ascii //weight: 3
        $x_2_3 = "_Z12CopyMemoryExPvS_y" ascii //weight: 2
        $x_1_4 = "TpAllocInjection.cpp" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_KKB_2147963162_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.KKB!MTB"
        threat_id = "2147963162"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "21"
        strings_accuracy = "High"
    strings:
        $x_6_1 = "billion.pythonanywhere.com" ascii //weight: 6
        $x_5_2 = "/heartbeat/%s" ascii //weight: 5
        $x_4_3 = "/command/%s" ascii //weight: 4
        $x_3_4 = "/response/%s" ascii //weight: 3
        $x_2_5 = "%s\\svchost.exe" ascii //weight: 2
        $x_1_6 = "{\"hostname\":\"%s\",\"user\":\"%s\",\"cwd\":\"%s\"}" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_KKB_2147963162_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.KKB!MTB"
        threat_id = "2147963162"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "19"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "SELECT DisplayName, Direction, Action, Enabled, Profile, ApplicationName, LocalPort, RemotePort FROM MSFT_NetFirewallRule" ascii //weight: 10
        $x_5_2 = "\\Microsoft\\Edge\\User Data\\Default\\History" ascii //weight: 5
        $x_3_3 = "\\Google\\Chrome\\User Data\\Default\\History" ascii //weight: 3
        $x_1_4 = "\\Mozilla\\Firefox\\Profiles\\*" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_KKC_2147963163_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.KKC!MTB"
        threat_id = "2147963163"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "14"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "xor_data.dat" ascii //weight: 10
        $x_10_2 = "custom_stream_data.dat" ascii //weight: 10
        $x_4_3 = "bypass\\bypass-agent\\workspace\\ssvagent_multi_custom_stream" ascii //weight: 4
        $x_4_4 = "bypass\\bypass-agent_2\\workspace\\ssvagent_threadless_xor_" ascii //weight: 4
        $x_4_5 = "bypass\\bypass-agent\\workspace\\ssvagent_remote_thread_hijack_xor_" ascii //weight: 4
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_10_*) and 1 of ($x_4_*))) or
            ((2 of ($x_10_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Zusy_MKE_2147964087_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.MKE!MTB"
        threat_id = "2147964087"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {89 ca 81 ea 1f 9c 3a 86 83 ea 01 81 c2 1f 9c 3a 86 0f af ca 83 e1 01 83 f9 00 0f 94 c1 83 f8 0a 0f 9c c2 88 c8 20 d0 30 d1 08 c8 a8 01}  //weight: 20, accuracy: High
        $x_15_2 = {89 ca 81 c2 2e 23 cd 35 83 ea 01 81 ea 2e 23 cd 35 0f af ca 83 e1 01 83 f9 00 41 0f 94 c3 83 f8 0a 41 0f 9c c2 44 88 d9 80 f1 ff 45 88 d0 41 80 f0 ff b2 01 80 f2 00 88 c8}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_SXO_2147964947_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.SXO!MTB"
        threat_id = "2147964947"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {32 c1 41 88 84 15 ec fc ff ff 81 e1 ff 00 00 80 79 ?? 49 81 c9 00 ff ff ff 41 42 83 fa 11 7c}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_CM_2147965191_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.CM!MTB"
        threat_id = "2147965191"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {48 89 e0 4c 8d 44 24 ?? 4c 89 40 ?? 48 89 50 ?? 48 8b 05 ?? ?? ?? ?? 45 31 c9 44 89 ca 45 89 c8 ff d0 85 c0 48 8d 0d ?? ?? ?? ?? 48 8d 05 ?? ?? ?? ?? 48 0f 45 c1 48 8b 00 48 b9 ?? ?? ?? ?? ?? ?? ?? ?? 48 01 c8 ff e0}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_LRC_2147965375_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.LRC!MTB"
        threat_id = "2147965375"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "21"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "[+] PE data : 0x%p" ascii //weight: 1
        $x_2_2 = "[-] Not a PE file" ascii //weight: 2
        $x_3_3 = "Failed in Relocating Image" ascii //weight: 3
        $x_4_4 = "[+] mimi decrypted" ascii //weight: 4
        $x_5_5 = "[-] Local Main Hollowing Failed" ascii //weight: 5
        $x_6_6 = "[+] mainThread suspended" ascii //weight: 6
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_AHC_2147965511_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.AHC!MTB"
        threat_id = "2147965511"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "60"
        strings_accuracy = "High"
    strings:
        $x_30_1 = "[v] Attempting To Steal Opened File Handles..." ascii //weight: 30
        $x_10_2 = "Failed To Generate Fake Command Line" ascii //weight: 10
        $x_20_3 = "[v] Caching %lu Browser Data Files..." ascii //weight: 20
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_SXP_2147966103_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.SXP!MTB"
        threat_id = "2147966103"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "40"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {35 ef 38 87 03 89 01 8b 42 ?? 35 bf 1e 66 b4 89 41 ?? 8b 42 ?? 35 78 0b ba 19 89 41 ?? 8b 42 ?? 35 bf a5 3c d7}  //weight: 30, accuracy: Low
        $x_10_2 = {21 48 ff c0 41 03 ?? 44 0f be 10 45 85 d2 75 ee}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_MCT_2147966862_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.MCT!MTB"
        threat_id = "2147966862"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {49 6e 6a 65 63 74 46 75 6e 63 00 00 00 00 00 00 63 6f 64 32 33 2d 63 6f 64 2e 65 78 65}  //weight: 1, accuracy: High
        $x_1_2 = {6e 00 6c 00 6f 00 61 00 64 00 5c 00 00 00 72 00 75 00 6e 00 61}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_SXQ_2147966938_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.SXQ!MTB"
        threat_id = "2147966938"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "40"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {41 8b c7 48 89 44 24 48 4c 89 74 24 50 e8 ?? ?? ?? ?? 4c 8d 4c 24 48 ba ff ff 1f 00 4c 8d 45 80 48 8d 4c 24 38 e8 ?? ?? ?? ?? 85 c0 75 08 48 83 7c 24 38 00 ?? ?? 48 8d 54 24 58 48 8b ce ff 15}  //weight: 30, accuracy: Low
        $x_10_2 = {0f b7 04 57 48 ff c2 03 c3 69 d8 01 01 00 00 8b c3 c1 e8 06 33 d8 48 3b d1 75 e5}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_ABRZ_2147967154_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.ABRZ!MTB"
        threat_id = "2147967154"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {40 32 74 84 ?? 40 88 74 84 ?? 32 5c 84 ?? 88 5c 84 ?? 44 32 5c 84 ?? 44 88 5c 84 ?? 44 32 54 84 ?? 44 88 54 84 ?? 48 ff c0 48 83 f8}  //weight: 5, accuracy: Low
        $x_5_2 = {42 0f b6 94 0c ?? ?? ?? ?? 42 30 14 09 49 ff c1 49 39 c1 7c eb}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_SXR_2147967181_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.SXR!MTB"
        threat_id = "2147967181"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {66 41 83 fa ?? 41 0f 42 c1 41 89 d1 49 83 c0 ?? 41 c1 e1 ?? 0f b6 c0 44 01 ca 01 c2 41 0f b7 00 66 85 c0 75 d3}  //weight: 20, accuracy: Low
        $x_5_2 = {41 89 d0 48 83 c1 ?? 41 c1 e0 ?? 44 01 c2 01 c2 0f b6 01 84 c0 75 e9}  //weight: 5, accuracy: Low
        $x_25_3 = "Global\\MtxA_" ascii //weight: 25
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_AHR_2147967193_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.AHR!MTB"
        threat_id = "2147967193"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "100"
        strings_accuracy = "High"
    strings:
        $x_40_1 = "{\"processes\":%s,\"av_detected\":%s,\"installed_software\":%s}" ascii //weight: 40
        $x_30_2 = "{\"browser\":\"%s\",\"path\":\"%s\",\"data_b64\":\"%s\"}" ascii //weight: 30
        $x_20_3 = "decrypt_chrome_aes_key" ascii //weight: 20
        $x_10_4 = "collect_browser_creds" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_MKF_2147967338_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.MKF!MTB"
        threat_id = "2147967338"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {69 c1 81 00 00 00 8b c8 c1 e9 0f 33 c8 8d 04 c9 8b c8 c1 e9 0c 33 c8 69 c1 01 08 00 00 8b c8 c1 e9 10 33 c8 69 c1 81 00 00 00 8b c8 c1 e9 0f 33 c8 8d 04 c9 8b c8 c1 e9 0c 33 c8 69 c1 01 08 00 00 8b c8 c1 e9 10 33 c8 48 83 ea 01}  //weight: 20, accuracy: High
        $x_15_2 = {41 33 84 18 14 21 00 00 41 3b 84 18 94 20 00 00 ?? ?? ?? ?? ?? ?? 41 ff c1 41 81 c2 83 5e 1c 7b 49 83 c0 04 41 83 f9 20}  //weight: 15, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_SXS_2147967427_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.SXS!MTB"
        threat_id = "2147967427"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {0f af c2 0f be 55 ?? 0f be 3d ?? ?? ?? ?? 03 fa 03 c7 33 d2 f7 f6 2b c1}  //weight: 6, accuracy: Low
        $x_4_2 = {83 c4 08 23 f0 d1 e6 2b de 8b 45 fc 8b 4d 08 88 1c 01}  //weight: 4, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_SXT_2147967625_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.SXT!MTB"
        threat_id = "2147967625"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "75"
        strings_accuracy = "High"
    strings:
        $x_30_1 = "chrome_get_key_abe_inject" ascii //weight: 30
        $x_25_2 = "do_forkbomb" ascii //weight: 25
        $x_20_3 = "drop_and_persist" ascii //weight: 20
        $x_15_4 = "do_start_keylog" ascii //weight: 15
        $x_5_5 = "grab_chromium_collect" ascii //weight: 5
        $x_5_6 = "grab_discord_collect" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_30_*) and 1 of ($x_20_*) and 1 of ($x_15_*) and 2 of ($x_5_*))) or
            ((1 of ($x_30_*) and 1 of ($x_25_*) and 1 of ($x_15_*) and 1 of ($x_5_*))) or
            ((1 of ($x_30_*) and 1 of ($x_25_*) and 1 of ($x_20_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Zusy_KKE_2147968227_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.KKE!MTB"
        threat_id = "2147968227"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "25"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {1f 42 0f b6 [0-25] c1 e2 05 29 ca 83 c2 11 42 88}  //weight: 20, accuracy: Low
        $x_5_2 = {0b 02 02 2a 00 18 00 00 00 ?? 00 00 00 02 00 00 fd 12}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_PGZB_2147968610_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.PGZB!MTB"
        threat_id = "2147968610"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "http://80.253.249.169:5000/terua.exe" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_MQR_2147969482_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.MQR!MTB"
        threat_id = "2147969482"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {4c 8d 8c 24 ?? 00 00 00 8d 55 ?? 44 8d 45 ?? 48 8b c8 48 89 44 24 ?? ff 15 ?? ?? ?? ?? 48 89 6c 24 ?? 44 8d 45 ?? 48 8d 0d ?? ?? ?? ?? 45 33 c9 ba 00 00 00 80 c7 44 24 28 80 00 00 00 c7 44 24 20 03 00 00 00 ff 15}  //weight: 5, accuracy: Low
        $x_3_2 = {44 8b 44 24 ?? 41 8d 50 ff 45 8d 48 ff 49 8d 48 ff 44 03 4d ?? f7 d2 48 03 cb 4c 23 ca 48 23 ca 4c 3b c9 74 20 b9 c1 00 00 00 ff 15 ?? ?? ?? ?? 48 8b 6c 24 ?? 4c 8b bc 24 ?? 00 00 00 33 c0 48 83 c4 ?? 5b c3 48 8b 4d ?? 49 8d 99 ?? ?? ?? ?? 41 b8 00 ?? ?? ?? 41 b9 ?? 00 00 00 48 8b d3 48 89 74 24 ?? ff 15 ?? ?? ?? ?? 48 8b f0 48 85 c0 75 ?? 44 8d 48 ?? 41 b8 00 ?? ?? ?? 48 8b d3 33 c9 ff 15 c4 d8 00 00 48 8b f0}  //weight: 3, accuracy: Low
        $x_1_3 = "\\Registry\\User\\%s\\Software\\%s" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_NWD_2147969800_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.NWD!MTB"
        threat_id = "2147969800"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "C:\\test\\mssip32\\x64\\Release\\mssip32.pdb" ascii //weight: 2
        $x_1_2 = "mkdir \"C:\\test\" >nul 2>&1 & cd /d \"%s\" >nul 2>&1 & copy /Y \"1277444444.cmd\"" ascii //weight: 1
        $x_1_3 = "powershell -Command \"Unblock-File -Path '1.cmd'\" >nul 2>&1 & del /F /Q" ascii //weight: 1
        $x_1_4 = "powershell -NoProfile -WindowStyle Hidden -Command \"Start-Process -FilePath '1.cmd' -Verb RunAs -WindowStyle Hidden\" >nul 2>&1" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_SXU_2147971317_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.SXU!MTB"
        threat_id = "2147971317"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "60"
        strings_accuracy = "High"
    strings:
        $x_30_1 = {48 89 e7 48 83 c7 08 48 81 ef 08 00 00 00 48 87 3c 24 5c 48 89 04 24 68 b8 79 17 76 68 93 8f be 6f}  //weight: 30, accuracy: High
        $x_25_2 = {49 89 e7 49 83 c7 08 49 81 c7 08 00 00 00 4c 87 3c 24 5c 68 0a ac ef 45 4c 89 34 24 4d 89 f6 68 3d 77 f6 35}  //weight: 25, accuracy: High
        $x_5_3 = "repos\\susano\\bin\\Release\\Loader" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_LRJ_2147972300_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.LRJ!MTB"
        threat_id = "2147972300"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {49 8b c1 45 0f b6 c1 83 e0 1f 0f b6 4c 04 38 44 32 c1 80 e1 07 46 32 04 0b 0f b6 d1 41 0f b6 c0 b9 08 00 00 00 2b ca d2 e0 0f b6 ca 41 d2 e8 41 0a c0 42 88 04 0b 49 ff c1 4c 3b cf}  //weight: 20, accuracy: High
        $x_10_2 = {30 0c 13 0f b6 c2 c0 c9 05 24 1f 32 0c 13 48 ff c2 02 c8 48 3b d7}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_SXV_2147972505_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.SXV!MTB"
        threat_id = "2147972505"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "40"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {48 89 45 d8 c7 45 48 05 00 00 00 49 bd ?? ?? ?? ?? ?? ?? ?? ?? 4c 89 6d e8 4c 8d 7d 38 4c 89 7d f0 49 8b 1f 49 33 dd 48 89 5d e0 4d 89 27 41 8b cc bf 03 00 00 00}  //weight: 30, accuracy: Low
        $x_10_2 = {49 33 dd 49 89 1f 4c 89 6d e8 4c 8d 7d 38 4c 89 7d f0 49 33 dd 48 89 5d e0 4d 89 27 41 8b cc}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_AHS_2147972508_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.AHS!MTB"
        threat_id = "2147972508"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "60"
        strings_accuracy = "High"
    strings:
        $x_30_1 = "[*] Phase 1: SysInfo, Browsers, Discord, Telegram" ascii //weight: 30
        $x_20_2 = "[*] Phase 2: Wallets, Sessions, Screenshots, Credentials, etc." ascii //weight: 20
        $x_10_3 = "[*] Phase 3: File collection, Gaming, VPN, Password managers" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_SXW_2147972664_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.SXW!MTB"
        threat_id = "2147972664"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {89 44 24 48 48 8d 1d ?? ?? ?? ?? 48 89 44 24 64 4c 8d 44 24 38 89 44 24 6c 0f 57 c0 48 8d 05 ?? ?? ?? ?? 48 89 5c 24 38 45 33 c9 48 89 44 24 40 ba 01 00 00 00 c7 44 24 60 00 00 01 00 33 c9 f3 0f 7f 44 24 50 ff 15 ?? ?? ?? ?? 4c 8d 4c 24 30 48 89 5c 24 30 41 b8 03 00 00 00 c7 44 24 20 01 00 00 00 48 8d 15 54 48 01 00 33 c9 ff 15}  //weight: 20, accuracy: Low
        $x_10_2 = "nightmare" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_AHV_2147972999_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.AHV!MTB"
        threat_id = "2147972999"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {48 8b 44 24 40 8b 4c 24 34 83 c1 01 89 c9 89 14 c8 8b 54 24 2c 48 8b 44 24 40 8b 4c 24 34 83 c1 ?? 89 c9 89 54 c8 04}  //weight: 30, accuracy: Low
        $x_20_2 = {48 8b 44 24 38 48 8b 4c 24 38 48 63 49 3c 48 01 c8 48 89 44 24 30 48 8b 44 24 30 8b 40 28 48 8b 4c 24 40 48 01 c8}  //weight: 20, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_LRM_2147973747_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.LRM!MTB"
        threat_id = "2147973747"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "45"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Global\\StormC2ClientMutex_8b2k" ascii //weight: 1
        $x_2_2 = "--headless=new --no-first-run --no-default-browser-check --disable-sync" ascii //weight: 2
        $x_3_3 = ",\"method\":\"Page.navigate\",\"params\":{\"url\":\"https://" ascii //weight: 3
        $x_4_4 = "You Can't Stop It" ascii //weight: 4
        $x_5_5 = "not hidden path, launching copy and exit" ascii //weight: 5
        $x_6_6 = "hidden copy running, entering c2_loop" ascii //weight: 6
        $x_7_7 = "\\sc2client.log" ascii //weight: 7
        $x_8_8 = "watchdog: runkey restored" ascii //weight: 8
        $x_9_9 = "vm/sandbox detected, exiting" ascii //weight: 9
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_SXX_2147973757_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.SXX!MTB"
        threat_id = "2147973757"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {8a 84 24 df 00 00 00 4c 8b 84 24 d0 00 00 00 4c 89 c1 48 [0-13] 48 89 8c 24 c0 00 00 00 42 88 84 04 00 01 00 00 [0-1] 8a 84 ?? ?? 02 00 00 84 c0 0f 95 c2 49 81 e8 f7 00 00 00 41 0f 92 c0 44 20 c2 f6 c2 01 48 89 8c 24 d0 00 00 00 88 84 24 df 00 00 00 75}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_SXY_2147973771_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.SXY!MTB"
        threat_id = "2147973771"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "High"
    strings:
        $x_30_1 = {48 b8 a4 6c 3b 2f cc 03 93 18 48 89 44 24 10 c6 44 24 18 7e c6 44 24 19 df c6 44 24 1a b8 c6 44 24 1b 68 c6 44 24 1c 66 c6 44 24 1d c3 c6 44 24 1e 00 48 8b 44 24 48 48 b9 a4 6c 3b 2f cc 03 93 18}  //weight: 30, accuracy: High
        $x_20_2 = {48 8b 44 24 60 48 ff c0 48 89 44 24 60 48 83 7c 24 60 2d 73 18 48 8b 44 24 60 48 8b 8c 24 f8 00 00 00 48 03 c8 48 8b c1 c6 00 00 eb d3}  //weight: 20, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_AZU_2147973816_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.AZU!MTB"
        threat_id = "2147973816"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {49 3b 66 10 0f 86 85 01 00 00 55 48 89 e5 48 83 ec 18 8b 0d 20 52 43 00 85 c9 75 22 b8 ?? ?? ?? ?? ?? ?? ?? ?? ?? 48 85 db 0f 85 47 01 00 00 ?? b9 01 00 00 00 48 8d 15 fc 51 43 00 87 0a 8b 0d f0 51 43 00 85 c9 74 10 48 8b 0d 09 54 39 00 48 8b 15 fa 53 39 00 eb 0a}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_AZYU_2147973817_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.AZYU!MTB"
        threat_id = "2147973817"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {45 0f b7 04 4b 41 31 d0 66 44 89 04 48 41 89 d0 41 c1 e0 06 46 8d 44 02 13 41 8d 14 08 49 0f af d2 48 c1 ea 27 44 69 ca fb 00 00 00 41 8d 14 08 48 83 c1 01 44 29 ca 83 c2 01}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_KMK_2147974102_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.KMK!MTB"
        threat_id = "2147974102"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_4_1 = {48 8b 84 24 c8 00 00 00 48 8b 4c 24 60 8a 8c 0c 50 01 00 00 32 08 88 08 48 8b 8c 24 48 01 00 00 48 89 c8 48 83 c0 01 48 89 44 24 30 48 39 c8}  //weight: 4, accuracy: High
        $x_1_2 = "[krl] console_ok" ascii //weight: 1
        $x_1_3 = "payload_returned" ascii //weight: 1
        $x_1_4 = "main() entered" ascii //weight: 1
        $x_1_5 = "gadget: 0x" ascii //weight: 1
        $x_1_6 = "ret_gad: 0x" ascii //weight: 1
        $x_1_7 = "\\Temp\\kr_step" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_GPKC_2147974202_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.GPKC!MTB"
        threat_id = "2147974202"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "High"
    strings:
        $x_15_1 = {49 75 3b df 0d 14 55 8c 0d 14 55 8c 0d 14 55 8c 0d 14 55 8c 0c 14 55 8c f6 63 55 8d 0c 14 55 8c f6 63 57 8d 0c 14 55 8c 52 69 63 68 0d 14 55 8c}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_GPKF_2147974207_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.GPKF!MTB"
        threat_id = "2147974207"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "High"
    strings:
        $x_15_1 = {74 0e 92 04 01 8f 91 05 74 0e 94 04 bc 8f 91 05 74 0e 95 04 1e 8f 91 05 8a 06 6c 05 0c 8f 91 05 8a 06 92 04 1b 8f 91 05 8a 06 95 04 1d 8f 91 05}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_MKH_2147974235_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.MKH!MTB"
        threat_id = "2147974235"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_35_1 = {66 c7 84 24 83 06 00 00 70 73 66 c7 84 24 80 06 00 00 68 74 c7 84 24 85 06 00 00 3a 2f 2f 00 c6 84 24 82 06 00 00 74 66 c7 84 24 a3 01 00 00 69 6f c7 84 24 9d 01 00 00 6b 5f 76 65 c7 84 24 ab 01 00 00 69 6f 6e 3d c7 84 24 98 01 00 00 2f 63 68 65 66 c7 84 24 a6 01 00 00 3f 76}  //weight: 35, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_MKI_2147974539_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.MKI!MTB"
        threat_id = "2147974539"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_10_1 = ">>> HOSTS_INTEGRITY_GUARD_BEGIN >>>" ascii //weight: 10
        $x_5_2 = "<<< HOSTS_INTEGRITY_GUARD_END <<<" ascii //weight: 5
        $x_3_3 = "--restore-hosts" ascii //weight: 3
        $x_2_4 = "schtasks /create /tn \"%s\" /tr \"\\\"%s\\\" --restore \\\"%s\\\"\" /sc onstart /ru SYSTEM /rl HIGHEST /f >nul 2>" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_MKG_2147974770_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.MKG!MTB"
        threat_id = "2147974770"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {42 0f b6 84 31 e8 66 01 00 34 ?? 0f b6 c0 66 89 44 4d 30 48 ff c1 48 83 f9}  //weight: 20, accuracy: Low
        $x_15_2 = {42 0f b6 84 31 80 66 01 00 48 8d 49 01 34 ?? 88 44 0d cf 48 83 ea}  //weight: 15, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_AHH_2147975995_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.AHH!MTB"
        threat_id = "2147975995"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "60"
        strings_accuracy = "High"
    strings:
        $x_30_1 = "kAutoFill: Edge unknown exception" ascii //weight: 30
        $x_20_2 = "kCookies: Firefox EXCEPTION %s" ascii //weight: 20
        $x_10_3 = "kPasswords: dump OK size=%zu" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_SXZ_2147976262_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.SXZ!MTB"
        threat_id = "2147976262"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "55"
        strings_accuracy = "High"
    strings:
        $x_20_1 = "%s\\sysupdate.bat" ascii //weight: 20
        $x_10_2 = "[PERSISTENCE] Registry RunOnce added:" ascii //weight: 10
        $x_10_3 = "[PERSISTENCE] Registry RunOnce already exists:" ascii //weight: 10
        $x_10_4 = "[PERSISTENCE] Restorer process created:" ascii //weight: 10
        $x_5_5 = "JohnnySilverhandSign.txt" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_MKK_2147976335_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.MKK!MTB"
        threat_id = "2147976335"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "c2.freemasonry.dev" ascii //weight: 10
        $x_5_2 = "Global\\MSN_%s_%s" ascii //weight: 5
        $x_3_3 = "Monitor from %s (OS: windows/amd64) (User: %s)" ascii //weight: 3
        $x_2_4 = "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \"%s\"" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_XTV_2147976351_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.XTV!MTB"
        threat_id = "2147976351"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {0f b6 94 05 50 11 00 00 49 8d 42 01 41 30 50 f8 83 e0 03 41 30 50 fc 49 83 c2 06 0f b6 8c 05 50 11 00 00 41 8d 41 fe 41 30 48 f9 83 e0 03 41 30 48 fd 0f b6 84 05 50 11 00 00 41 30 40 fa 41 8d 41 ff 83 e0 03 41 83 c1 06}  //weight: 2, accuracy: High
        $x_1_2 = "\\Users\\Public" ascii //weight: 1
        $x_1_3 = "CreateDirectoryA" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_LR_2147976672_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.LR!MTB"
        threat_id = "2147976672"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {42 0f b6 0c 0a 49 ff c1 48 33 c1 49 0f af c2 4d 3b c8}  //weight: 20, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_LR_2147976672_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.LR!MTB"
        threat_id = "2147976672"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {48 ff c1 80 3c 08 00 75 ?? 48 83 f9 03 76 ?? 0f b7 08 b8 3a 2f 00 00 2b c8 75 ?? 0f b6 4a 02 83 e9 2f}  //weight: 20, accuracy: Low
        $x_10_2 = {48 8b 43 58 83 4b 70 01 ff 08 48 8b 4b 40 48 8b 11 48 8d 42 01 48 89 01 41 8b c4 44 88 22}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_LR_2147976672_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.LR!MTB"
        threat_id = "2147976672"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_30_1 = {49 83 c3 04 4c 89 58 08 4d 8b c3 89 48 24 41 0f b6 0b 83 e1 0f 4c 0f be 94 31 a0 0f 38 00 0f b6 8c 31 b0 0f 38 00 4d 2b c2 41 8b 50 fc 4c 89 40 08 d3 ea 89 50 18 41 0f b6 08 4d 8b c3 83 e1 0f 4c 0f be 8c 31 a0 0f 38 00 0f b6 8c 31 b0 0f 38 00 4d 2b c1 4d 2b c2 41 8b 50 fc d3 ea 4c 89 40 08}  //weight: 30, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_LR_2147976672_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.LR!MTB"
        threat_id = "2147976672"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "25"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {75 2b 49 8d 85 cc fe ff ff 83 fa 08 89 8d dc fe ff ff 0f 43 c3 33 d2 66 89 14 48 8b 95 e0 fe ff ff 8b 8d dc fe ff ff 8b 9d cc fe ff ff 8b c2 2b c1 83 f8 0b 72 32 83 fa 08 8d b5 cc fe ff ff 6a 16 0f 43 f3}  //weight: 20, accuracy: High
        $x_2_2 = "[Init] System Lang: %u, Free Space: %llu MB" ascii //weight: 2
        $x_3_3 = "GoogleUpdate_Cache.tmp" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_LR_2147976672_4
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.LR!MTB"
        threat_id = "2147976672"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {66 c7 84 24 86 01 00 00 45 69 48 b8 53 75 8d 87 12 5e 82 0c 48 89 84 24 70 08 00 00 c6 84 24 d7 00 00 00 9b 48 b8 d5 61 7e 1c c0 06 a5 54 48 89 84 24 60 08 00 00 66 c7 84 24 82 01 00 00 31 44 48 b8 82 8c 94 9c ac 60 6f 05 48 89 84 24 90 08 00 00 c7 84 24 64 02 00 00 58 66 b0 9a c7 84 24 60 02 00 00 e5 a1 58 be c6 84 24 d2 00 00 00 18 c7 84 24 68 02 00 00 e5 0f a8 aa c7 84 24 74 02 00 00 a7 ff ff ff 66 c7 84 24 80 01 00 00 56 6e}  //weight: 20, accuracy: High
        $x_10_2 = {48 89 84 24 70 04 00 00 8a 84 24 9e 00 00 00 00 d8 f6 d0 0f b6 c0 6b c0 d7 40 00 de 40 28 f0 0f b6 c0 48 89 84 24 78 04 00 00 48 89 bc 24 80 04 00 00}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_LR_2147976672_5
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.LR!MTB"
        threat_id = "2147976672"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "28"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "] Press <Enter> To Copy The Payload ..." ascii //weight: 1
        $x_2_2 = "%sseed_phrase.txt" ascii //weight: 2
        $x_3_3 = "seed phrase for wallet1 - 1265$" ascii //weight: 3
        $x_4_4 = "Press <ENTER> to decrypt..." ascii //weight: 4
        $x_5_5 = "Press <ENTER> to inject..." ascii //weight: 5
        $x_6_6 = "%s\\bullshit.txt" ascii //weight: 6
        $x_7_7 = "%s\\AppCache\\Log_%02d-%02d[%02d.%02d].txt" ascii //weight: 7
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_LR_2147976672_6
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.LR!MTB"
        threat_id = "2147976672"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "28"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Failed to decode decrypted password as UTF-8" ascii //weight: 1
        $x_2_2 = "Password: [NSS_ENCRYPTED]" ascii //weight: 2
        $x_3_3 = "[DEBUG] Processing Telegram:" ascii //weight: 3
        $x_4_4 = "Clipboard.txtClipboard Content" ascii //weight: 4
        $x_5_5 = "Downloads.txtDownloads History" ascii //weight: 5
        $x_6_6 = "LEFT JOIN urls u ON duc.chain_index = 0 AND u.id = duc.url_id" ascii //weight: 6
        $x_7_7 = "ORDER BY d.start_time DESC" ascii //weight: 7
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_LR_2147976672_7
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.LR!MTB"
        threat_id = "2147976672"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "36"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "[trace] exception 0x%08lX at %p in %ls (+0x%zX)" ascii //weight: 1
        $x_2_2 = "[hold] target called ExitProcess(%u) -- intercepted, process stays alive" ascii //weight: 2
        $x_3_3 = "[hold] pid = %lu : open Task Manager and you should see ONLY this loader process," ascii //weight: 3
        $x_4_4 = "[hold]        no <target>.exe process exists, because it is just a mapped image." ascii //weight: 4
        $x_5_5 = "[4/10] copying headers and sections ..." ascii //weight: 5
        $x_6_6 = "[1/10] using in-memory image for \"%ls\" (%zu bytes)" ascii //weight: 6
        $x_7_7 = "[10/10] calling TLS callbacks (DLL_PROCESS_ATTACH) ..." ascii //weight: 7
        $x_8_8 = "[dokan] silent elevate: Run -> %ls  %ls (hr=0x%08lX)" ascii //weight: 8
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_MKJ_2147977155_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.MKJ!MTB"
        threat_id = "2147977155"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {48 89 4c 05 70 48 8b 45 70 48 63 48 04 8d 91 58 ff ff ff 89 54 0d 6c 48 8b 45 70 48 63 48 04}  //weight: 20, accuracy: High
        $x_10_2 = "DisableIntrusionPreventionSystem" ascii //weight: 10
        $x_5_3 = "DisableInformationProtectionControl" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_AA_2147977203_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.AA!MTB"
        threat_id = "2147977203"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_11_1 = {44 8b 04 0f 44 31 04 0b 48 39 ca 75}  //weight: 11, accuracy: High
        $x_9_2 = {48 ff c1 44 0f b6 44 0f ff 44 30 44 0b ff 48 83 ea}  //weight: 9, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_AA_2147977203_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.AA!MTB"
        threat_id = "2147977203"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {41 8b c6 48 6b c0 ?? 33 d2 48 f7 f1 b9 ?? ?? ?? ?? 3b c1 0f 4e c8}  //weight: 6, accuracy: Low
        $x_4_2 = {0f 57 c0 0f 11 45 b0 4c 89 65 c0 4c 89 65 c8 4c 8d 76 0c 49 83 fe}  //weight: 4, accuracy: High
        $x_7_3 = "Loader/1.0" ascii //weight: 7
        $x_3_4 = "Dowloading failed" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_AA_2147977203_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.AA!MTB"
        threat_id = "2147977203"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "90"
        strings_accuracy = "High"
    strings:
        $x_50_1 = "Remove-Item \"$ud\\SingletonLock\",\"$ud\\SingletonSocket\",\"$ud\\SingletonCookie\",\"$ud\\lockfile\" -Force -EA SilentlyContinue" ascii //weight: 50
        $x_40_2 = "$r=$ws.ReceiveAsync([ArraySegment[byte]]::new($buf),$cts.Token).GetAwaiter().GetResult()" ascii //weight: 40
        $x_30_3 = "_keys_init.txt" ascii //weight: 30
        $x_20_4 = "_clip_init.txt" ascii //weight: 20
        $x_10_5 = "_ss_init.jpg" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_40_*) and 1 of ($x_30_*) and 1 of ($x_20_*))) or
            ((1 of ($x_50_*) and 1 of ($x_30_*) and 1 of ($x_10_*))) or
            ((1 of ($x_50_*) and 1 of ($x_30_*) and 1 of ($x_20_*))) or
            ((1 of ($x_50_*) and 1 of ($x_40_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Zusy_AD_2147978480_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.AD!MTB"
        threat_id = "2147978480"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_9_1 = {44 8d 50 bf 48 83 c2 ?? 44 0f b6 c8 83 c8 ?? 66 41 83 fa ?? 41 0f 43 c1 0f b7 c0 44 31 c0 c1 c0}  //weight: 9, accuracy: Low
        $x_11_2 = {48 89 c2 83 e2 0f 41 0f b6 14 11 41 32 14 02 41 88 14 03 48 83 c0}  //weight: 11, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_HM_2147979742_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.HM!MTB"
        threat_id = "2147979742"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "agent-619e.exe.crypted.exe" ascii //weight: 1
        $x_1_2 = "vxH0" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_PM_2147981906_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.PM!MTB"
        threat_id = "2147981906"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "ttp://31.77.148.141/x7q2" ascii //weight: 5
        $x_5_2 = "ttps://xaipsmp.fun/x7q2" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_Win64_Zusy_AP_2147982131_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.AP!MTB"
        threat_id = "2147982131"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {74 00 70 00 3a 00 2f 00 2f 00 38 00 39 00 2e 00 31 00 32 00 34 00 2e 00 [0-12] 3a 00 36 00 30 00 30 00 31 00 2f 00 73 00 2f 00 [0-50] 2f 00 64 00 6f 00 77 00 6e 00 6c 00 6f 00 61 00 64 00}  //weight: 10, accuracy: Low
        $x_10_2 = {74 70 3a 2f 2f 38 39 2e 31 32 34 2e [0-12] 3a 36 30 30 31 2f 73 2f [0-50] 2f 64 6f 77 6e 6c 6f 61 64}  //weight: 10, accuracy: Low
        $x_6_3 = "%04u-%02u-%02u_%02u-%02u-%02u_%s.%s" ascii //weight: 6
        $x_4_4 = "gMicroSip.ini" ascii //weight: 4
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_10_*) and 1 of ($x_6_*) and 1 of ($x_4_*))) or
            ((2 of ($x_10_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_Zusy_AT_2147982439_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.AT!MTB"
        threat_id = "2147982439"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_6_1 = {41 8a 14 00 32 14 06 41 88 54 05 00 48 ff c0 48 39 c7 75}  //weight: 6, accuracy: High
        $x_4_2 = {80 30 a5 48 ff c0 48 39 d0 75}  //weight: 4, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_AZ_2147983128_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.AZ!MTB"
        threat_id = "2147983128"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {89 c1 80 f1 ?? 40 00 e9 30 0c 07 48 ff c0 48 39 c3 75}  //weight: 10, accuracy: Low
        $x_6_2 = {49 89 c2 43 0f b6 34 08 49 ff c1 48 31 f0 49 0f af c3 49 83 f9}  //weight: 6, accuracy: High
        $x_4_3 = {8a 14 01 30 54 01 ?? 48 ff c0 48 83 f8}  //weight: 4, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_Zusy_AJ_2147984500_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Zusy.AJ!MTB"
        threat_id = "2147984500"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Zusy"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {41 89 c4 48 83 c1 01 41 c1 e4 ?? 44 01 e0 01 d0 0f b6 11 84 d2 75 ?? 35 ?? ?? ?? ?? 41 39 c2 74 ?? 49 83 c0 ?? 4d 39 d8 75 be}  //weight: 10, accuracy: Low
        $x_6_2 = {0f b7 c2 49 83 c0 ?? 0f b6 d2 44 8d 48 bf 83 c0 20 41 83 f9 ?? 0f 43 c2 89 ca c1 e2 ?? 01 d1 41 0f b7 10 01 c1 66 85 d2}  //weight: 6, accuracy: Low
        $x_4_3 = {44 0f b6 0c 0e 41 83 f1 ?? 44 88 0c 0a 48 83 c1 ?? 48 39 cb 75}  //weight: 4, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

