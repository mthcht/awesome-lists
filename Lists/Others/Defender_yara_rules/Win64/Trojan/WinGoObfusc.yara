rule Trojan_Win64_WinGoObfusc_LK_2147841078_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/WinGoObfusc.LK!MTB"
        threat_id = "2147841078"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "WinGoObfusc"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {44 0f b6 44 0c 77 44 0f b6 4c 0c 5e 45 29 c1 44 88 4c 0c 5e 48 ff c1 48 83 f9 19 7c e3}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_WinGoObfusc_TB_2147843830_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/WinGoObfusc.TB!MTB"
        threat_id = "2147843830"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "WinGoObfusc"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {44 89 6c 24 28 8b 54 24 20 c1 ea 18 0f b6 d2 41 8b 14 97 42 33 54 a0 08 41 c1 ed 08 8b 7c 24 14 44 0f b6 cf 8b 5c 24 1c c1 eb 10 45 0f b6 ed 0f b6 db 33 14 9e 43 33 14 a8 43 33 14 8a}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_WinGoObfusc_RN_2147850771_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/WinGoObfusc.RN!MTB"
        threat_id = "2147850771"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "WinGoObfusc"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {48 8b 2d 0b 08 00 00 48 8d be 00 f0 ff ff bb 00 10 00 00 50 49 89 e1 41 b8 04 00 00 00 48 89 da 48 89 f9 48 83 ec 20 ff d5 48 8d 87 af 01 00 00 80 20 7f 80 60 28 7f 4c 8d 4c 24 20 4d 8b 01 48 89 da 48 89 f9 ff d5}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_WinGoObfusc_MK_2147901380_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/WinGoObfusc.MK!MTB"
        threat_id = "2147901380"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "WinGoObfusc"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {49 ff c3 8b 5c 24 20 c1 eb 18 0f b6 db 45 8b 0c 9f 46 33 4c a0 0c c1 ef 08 8b 5c 24 10 0f b6 db 44 8b 6c 24 28 41 c1 ed 10 40 0f b6 ff 45 0f b6 ed 46 33 0c ae 45 33 0c b8 45 33 0c 9a 49 8d 5c 24 04 48 8b 7c 24 30}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_WinGoObfusc_TMC_2147969492_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/WinGoObfusc.TMC!MTB"
        threat_id = "2147969492"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "WinGoObfusc"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {48 89 94 24 c0 17 01 00 48 c7 84 24 e0 17 01 00 43 00 00 00 48 c7 84 24 e8 17 01 00 43}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_WinGoObfusc_EX_2147984375_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/WinGoObfusc.EX!MTB"
        threat_id = "2147984375"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "WinGoObfusc"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {0f b6 0c 10 48 89 c3 48 83 e3 e0 48 89 c6 48 29 de 48 8d 1d ?? ?? ?? ?? 0f b6 34 1e 31 f1 88 0c 02 48 ff c0 0f 1f 84 00 00 00 00 00 48 3d b8 2b 00 00 7c}  //weight: 5, accuracy: Low
        $x_2_2 = "knBgT455AKCyPcpECPy-/vZMr0CMIesT2J23UYF8o/1QbZX-65hu7KQkXUxESj/hW3k8JSYNqN2cEoNPsdF" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_WinGoObfusc_EY_2147984382_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/WinGoObfusc.EY!MTB"
        threat_id = "2147984382"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "WinGoObfusc"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "14"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "main.shellExists" ascii //weight: 1
        $x_1_2 = "main.resolveShellOrder" ascii //weight: 1
        $x_1_3 = "main.shellConfig.command" ascii //weight: 1
        $x_1_4 = "main.findShell" ascii //weight: 1
        $x_1_5 = "main.resolveWindowsShell" ascii //weight: 1
        $x_1_6 = "main.windowsGitRoots" ascii //weight: 1
        $x_1_7 = "main.windowsCommandOutput" ascii //weight: 1
        $x_1_8 = "main.windowsExecutablePaths" ascii //weight: 1
        $x_1_9 = "main.usableWindowsBash" ascii //weight: 1
        $x_1_10 = "main.windowsBashConfig" ascii //weight: 1
        $x_1_11 = "main.newTaskOutput" ascii //weight: 1
        $x_1_12 = "main.decode" ascii //weight: 1
        $x_2_13 = "8Fpo6ZHRGVWNZATFReRZ/U878fYkbNgGxfeaLmDQe/lWa1sigR8vdpzhea30JU/-gfQx-PhvEfQxXa_RYyz" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

