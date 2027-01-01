rule Trojan_MSIL_Lausivloader_WEQ_2147975779_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Lausivloader.WEQ!MTB"
        threat_id = "2147975779"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Lausivloader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_4_1 = {00 00 00 00 02 00 00 01 57 ff b7 3f 09 1f 00 00 00 fa a5 33 00 16 00 00 01 00 00 00 9a 01 00 00 66 07 00 00 ff 0a 00 00 e2 21 00 00 5d 0a 00 00 c2 00 00 00 4e 05 00 00 08 03 00 00 6c 06 00 00 ad 01 00 00 02 00 00 00 07 00 00 00 04 00 00 00 1a 02 00 00 05 00 00 00 07 00 00 00 ac 00 00 00 05 03 00 00 cf 04 00 00 bd 00 00 00 08 00 00 00 d6 00 00 00 2a 00 00 00 02 00 00 00 01 00 00 00 0a 00 00 00 01 00 00 00 88 00 00 00 46 00 00 00 7c 00 00 00 1c 00 00 00}  //weight: 4, accuracy: High
        $x_3_2 = "OtnmpxnddVnptbN" ascii //weight: 3
        $x_1_3 = "Microsoft.Win32.TaskScheduler_protected.dll" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Lausivloader_WZQ_2147976216_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Lausivloader.WZQ!MTB"
        threat_id = "2147976216"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Lausivloader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_4_1 = {00 00 00 00 02 00 00 01 57 ff b7 3f 09 1f 00 00 00 fa a5 33 00 16 00 00 01 00 00 00 92 01 00 00 b4 01 00 00 4e 05 00 00 1c 0b 00 00 3a 0a 00 00 c2 00 00 00 2a 05 00 00 08 03 00 00 6b 06 00 00 ad 01 00 00 02 00 00 00 07 00 00 00 04 00 00 00 11 02 00 00 05 00 00 00 07 00 00 00 ac 00 00 00 05 03 00 00 cf 04 00 00 bd 00 00 00 08 00 00 00 d6 00 00 00 2a 00 00 00 02 00 00 00 01 00 00 00 0a 00 00 00 03 00 00 00 87 00 00 00 46 00 00 00 7c 00 00 00 1c 00 00 00}  //weight: 4, accuracy: High
        $x_3_2 = "OtnmpxnddVnptbN" ascii //weight: 3
        $x_1_3 = "Microsoft.Win32.TaskScheduler_protected.dll" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Lausivloader_WRN_2147976248_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Lausivloader.WRN!MTB"
        threat_id = "2147976248"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Lausivloader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "21"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "OtnmpxnddVnptbN" ascii //weight: 10
        $x_4_2 = "ChaveSecretaGlobal" ascii //weight: 4
        $x_1_3 = "DownloadData" ascii //weight: 1
        $x_1_4 = "StrReverse" ascii //weight: 1
        $x_1_5 = "FromBase64String" ascii //weight: 1
        $x_1_6 = "CreateEncryptor" ascii //weight: 1
        $x_1_7 = "RegisterTaskDefinition" ascii //weight: 1
        $x_1_8 = "BootTrigger" ascii //weight: 1
        $x_1_9 = "Microsoft.Win32.TaskScheduler_protected.dll" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Lausivloader_WVN_2147976324_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Lausivloader.WVN!MTB"
        threat_id = "2147976324"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Lausivloader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "21"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "OtnmpxnddVnptbN" ascii //weight: 10
        $x_4_2 = "ChaveSecretaGlobal" ascii //weight: 4
        $x_1_3 = "DownloadData" ascii //weight: 1
        $x_1_4 = "StrReverse" ascii //weight: 1
        $x_1_5 = "FromBase64String" ascii //weight: 1
        $x_1_6 = "CreateDecryptor" ascii //weight: 1
        $x_1_7 = "RegisterTaskDefinition" ascii //weight: 1
        $x_1_8 = "BootTrigger" ascii //weight: 1
        $x_1_9 = "Microsoft.Win32.TaskScheduler_protected.dll" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Lausivloader_W_2147977060_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Lausivloader.W!MTB"
        threat_id = "2147977060"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Lausivloader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "OtnmpxnddVnptbN" ascii //weight: 10
        $x_4_2 = "ChaveSecretaGlobal" ascii //weight: 4
        $x_1_3 = "DownloadData" ascii //weight: 1
        $x_1_4 = "StrReverse" ascii //weight: 1
        $x_1_5 = "FromBase64String" ascii //weight: 1
        $x_1_6 = "CreateDecryptor" ascii //weight: 1
        $x_1_7 = "RegisterTaskDefinition" ascii //weight: 1
        $x_1_8 = "Microsoft.Win32.TaskScheduler.dll" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Lausivloader_WQ_2147977541_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Lausivloader.WQ!MTB"
        threat_id = "2147977541"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Lausivloader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "23"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "OtnmpxnddVnptbN" ascii //weight: 10
        $x_4_2 = "ChaveSecretaGlobal" ascii //weight: 4
        $x_1_3 = "ZwUnmapViewOfSection" ascii //weight: 1
        $x_1_4 = "SetThreadContext" ascii //weight: 1
        $x_1_5 = "CreateProcess" ascii //weight: 1
        $x_1_6 = "WriteProcessMemory" ascii //weight: 1
        $x_1_7 = "FromBase64String" ascii //weight: 1
        $x_1_8 = "CreateDecryptor" ascii //weight: 1
        $x_1_9 = "RegisterTaskDefinition" ascii //weight: 1
        $x_1_10 = "BootTrigger" ascii //weight: 1
        $x_1_11 = "Microsoft.Win32.TaskScheduler.dll" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Lausivloader_MA_2147977877_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Lausivloader.MA!MTB"
        threat_id = "2147977877"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Lausivloader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "19"
        strings_accuracy = "High"
    strings:
        $x_4_1 = "ChaveSecretaGlobal" ascii //weight: 4
        $x_2_2 = "trailer" ascii //weight: 2
        $x_2_3 = "praia" ascii //weight: 2
        $x_2_4 = "casa" ascii //weight: 2
        $x_1_5 = "ZwUnmapViewOfSection" ascii //weight: 1
        $x_1_6 = "SetThreadContext" ascii //weight: 1
        $x_1_7 = "CreateProcess" ascii //weight: 1
        $x_1_8 = "WriteProcessMemory" ascii //weight: 1
        $x_1_9 = "FromBase64String" ascii //weight: 1
        $x_1_10 = "CreateDecryptor" ascii //weight: 1
        $x_1_11 = "RegisterTaskDefinition" ascii //weight: 1
        $x_1_12 = "BootTrigger" ascii //weight: 1
        $x_1_13 = "Microsoft.Win32.TaskScheduler.dll" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Lausivloader_MC_2147977943_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Lausivloader.MC!MTB"
        threat_id = "2147977943"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Lausivloader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "22"
        strings_accuracy = "High"
    strings:
        $x_4_1 = "ChaveSecretaGlobal" ascii //weight: 4
        $x_2_2 = "VerificarMinutos" ascii //weight: 2
        $x_2_3 = "cpiNcystvbmomsM" ascii //weight: 2
        $x_2_4 = "vzuwobbatvffzyN" ascii //weight: 2
        $x_1_5 = "ZwUnmapViewOfSection" ascii //weight: 1
        $x_1_6 = "SetThreadContext" ascii //weight: 1
        $x_1_7 = "CreateProcess" ascii //weight: 1
        $x_1_8 = "WriteProcessMemory" ascii //weight: 1
        $x_1_9 = "FromBase64String" ascii //weight: 1
        $x_1_10 = "CreateDecryptor" ascii //weight: 1
        $x_1_11 = "RegisterTaskDefinition" ascii //weight: 1
        $x_1_12 = "BootTrigger" ascii //weight: 1
        $x_1_13 = "SendEmail" ascii //weight: 1
        $x_1_14 = "Rijndael" ascii //weight: 1
        $x_1_15 = "VirtualAllocEx" ascii //weight: 1
        $x_1_16 = "Microsoft.Win32.TaskScheduler.dll" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Lausivloader_DC_2147978318_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Lausivloader.DC!MTB"
        threat_id = "2147978318"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Lausivloader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "25"
        strings_accuracy = "High"
    strings:
        $x_4_1 = "ChaveSecretaGlobal" ascii //weight: 4
        $x_2_2 = "VerificarMinutos" ascii //weight: 2
        $x_2_3 = "cpiNcystvbmomsM" ascii //weight: 2
        $x_2_4 = "vzuwobbatvffzyN" ascii //weight: 2
        $x_2_5 = "powershell -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -Command \"[System.Net.WebClient]::New().DownloadFile('" ascii //weight: 2
        $x_1_6 = "ZwUnmapViewOfSection" ascii //weight: 1
        $x_1_7 = "SetThreadContext" ascii //weight: 1
        $x_1_8 = "CreateProcess" ascii //weight: 1
        $x_1_9 = "WriteProcessMemory" ascii //weight: 1
        $x_1_10 = "FromBase64String" ascii //weight: 1
        $x_1_11 = "CreateDecryptor" ascii //weight: 1
        $x_1_12 = "RegisterTaskDefinition" ascii //weight: 1
        $x_1_13 = "BootTrigger" ascii //weight: 1
        $x_1_14 = "SendEmail" ascii //weight: 1
        $x_1_15 = "get_UserPassword" ascii //weight: 1
        $x_1_16 = "vboxservice" ascii //weight: 1
        $x_1_17 = "VirtualAllocEx" ascii //weight: 1
        $x_1_18 = "Microsoft.Win32.TaskScheduler.dll" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Lausivloader_UC_2147978617_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Lausivloader.UC!MTB"
        threat_id = "2147978617"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Lausivloader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "21"
        strings_accuracy = "High"
    strings:
        $x_4_1 = "ChaveSecretaGlobal" ascii //weight: 4
        $x_3_2 = "HackForums.gigajew" ascii //weight: 3
        $x_1_3 = "System.Net.Http" ascii //weight: 1
        $x_1_4 = "ZwUnmapViewOfSection" ascii //weight: 1
        $x_1_5 = "SetThreadContext" ascii //weight: 1
        $x_1_6 = "CreateProcess" ascii //weight: 1
        $x_1_7 = "WriteProcessMemory" ascii //weight: 1
        $x_1_8 = "FromBase64String" ascii //weight: 1
        $x_1_9 = "CreateDecryptor" ascii //weight: 1
        $x_1_10 = "RegisterTaskDefinition" ascii //weight: 1
        $x_1_11 = "VirtualAllocEx" ascii //weight: 1
        $x_1_12 = "GetThreadContext" ascii //weight: 1
        $x_1_13 = "ResumeThread" ascii //weight: 1
        $x_1_14 = "CloseHandle" ascii //weight: 1
        $x_1_15 = "get_UserName" ascii //weight: 1
        $x_1_16 = "Microsoft.Win32.TaskScheduler.dll" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Lausivloader_UZ_2147978880_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Lausivloader.UZ!MTB"
        threat_id = "2147978880"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Lausivloader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "23"
        strings_accuracy = "High"
    strings:
        $x_6_1 = "006#5o6&qr1V" ascii //weight: 6
        $x_4_2 = "ChaveSecretaGlobal" ascii //weight: 4
        $x_2_3 = "DescriptografarEntradas" ascii //weight: 2
        $x_2_4 = "ConfiguracaoDescriptografia" ascii //weight: 2
        $x_1_5 = "System.Net.Http" ascii //weight: 1
        $x_1_6 = "FromBase64String" ascii //weight: 1
        $x_1_7 = "CreateDecryptor" ascii //weight: 1
        $x_1_8 = "RegisterTaskDefinition" ascii //weight: 1
        $x_1_9 = "get_UserName" ascii //weight: 1
        $x_1_10 = "Protect" ascii //weight: 1
        $x_1_11 = "Process" ascii //weight: 1
        $x_1_12 = "Memory" ascii //weight: 1
        $x_1_13 = "Microsoft.Win32.TaskScheduler.dll" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Lausivloader_UZ_2147978880_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Lausivloader.UZ!MTB"
        threat_id = "2147978880"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Lausivloader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "28"
        strings_accuracy = "High"
    strings:
        $x_6_1 = "006#5o6&qr1V" ascii //weight: 6
        $x_4_2 = "ChaveSecretaGlobal" ascii //weight: 4
        $x_1_3 = "System.Net.Http" ascii //weight: 1
        $x_1_4 = "ZwUnmapViewOfSection" ascii //weight: 1
        $x_1_5 = "SetThreadContext" ascii //weight: 1
        $x_1_6 = "CreateProcess" ascii //weight: 1
        $x_1_7 = "WriteProcessMemory" ascii //weight: 1
        $x_1_8 = "FromBase64String" ascii //weight: 1
        $x_1_9 = "CreateDecryptor" ascii //weight: 1
        $x_1_10 = "RegisterTaskDefinition" ascii //weight: 1
        $x_1_11 = "VirtualAllocEx" ascii //weight: 1
        $x_1_12 = "GetThreadContext" ascii //weight: 1
        $x_1_13 = "ResumeThread" ascii //weight: 1
        $x_1_14 = "CloseHandle" ascii //weight: 1
        $x_1_15 = "get_UserName" ascii //weight: 1
        $x_1_16 = "Virtual" ascii //weight: 1
        $x_1_17 = "Protect" ascii //weight: 1
        $x_1_18 = "_TASK_LOGON_TYPE" ascii //weight: 1
        $x_1_19 = "Debugger Detected" ascii //weight: 1
        $x_1_20 = "Microsoft.Win32.TaskScheduler.dll" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Lausivloader_UR_2147979458_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Lausivloader.UR!MTB"
        threat_id = "2147979458"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Lausivloader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "31"
        strings_accuracy = "High"
    strings:
        $x_6_1 = "006#5o6&qr1V" ascii //weight: 6
        $x_4_2 = "ChaveSecretaGlobal" ascii //weight: 4
        $x_2_3 = "DescriptografarEntradas" ascii //weight: 2
        $x_1_4 = "Win32.RMP" ascii //weight: 1
        $x_1_5 = "Met_" ascii //weight: 1
        $x_1_6 = "Cls_" ascii //weight: 1
        $x_1_7 = "System.Net.Http" ascii //weight: 1
        $x_1_8 = "FromBase64String" ascii //weight: 1
        $x_1_9 = "CreateDecryptor" ascii //weight: 1
        $x_1_10 = "RegisterTaskDefinition" ascii //weight: 1
        $x_1_11 = "TASK_LOGON_INTERACTIVE_TOKEN_OR_PASSWORD" ascii //weight: 1
        $x_1_12 = "get_UserName" ascii //weight: 1
        $x_1_13 = "Virtual" ascii //weight: 1
        $x_1_14 = "Protect" ascii //weight: 1
        $x_1_15 = "Alloc" ascii //weight: 1
        $x_1_16 = "Write" ascii //weight: 1
        $x_1_17 = "Process" ascii //weight: 1
        $x_1_18 = "Memory" ascii //weight: 1
        $x_1_19 = "ResourceA" ascii //weight: 1
        $x_1_20 = "_TASK_LOGON_TYPE" ascii //weight: 1
        $x_1_21 = "Debugger Detected" ascii //weight: 1
        $x_1_22 = "Microsoft.Win32.TaskScheduler.dll" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Lausivloader_MZ_2147979654_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Lausivloader.MZ!MTB"
        threat_id = "2147979654"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Lausivloader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "25"
        strings_accuracy = "High"
    strings:
        $x_6_1 = "006#5o6&qr1V" ascii //weight: 6
        $x_4_2 = "ChaveSecretaGlobal" ascii //weight: 4
        $x_2_3 = "VerificarMinutos" ascii //weight: 2
        $x_1_4 = "System.Net.Http" ascii //weight: 1
        $x_1_5 = "CreateDecryptor" ascii //weight: 1
        $x_1_6 = "RegisterTaskDefinition" ascii //weight: 1
        $x_1_7 = "get_UserName" ascii //weight: 1
        $x_1_8 = "VirtualAllocEx" ascii //weight: 1
        $x_1_9 = "WriteProcessMemory" ascii //weight: 1
        $x_1_10 = "ZwUnmapViewOfSection" ascii //weight: 1
        $x_1_11 = "SetThreadContext" ascii //weight: 1
        $x_1_12 = "GetThreadContext" ascii //weight: 1
        $x_1_13 = "ResumeThread" ascii //weight: 1
        $x_1_14 = "CloseHandle" ascii //weight: 1
        $x_1_15 = "-NoProfile -ExecutionPolicy Bypass -EncodedCommand" ascii //weight: 1
        $x_1_16 = "Microsoft.Win32.TaskScheduler.dll" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Lausivloader_MZ_2147979654_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Lausivloader.MZ!MTB"
        threat_id = "2147979654"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Lausivloader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "36"
        strings_accuracy = "High"
    strings:
        $x_4_1 = "ChaveSecretaGlobal" ascii //weight: 4
        $x_4_2 = "Win32.RMP" ascii //weight: 4
        $x_2_3 = "ModernInjection" ascii //weight: 2
        $x_2_4 = "nuhf0Ha3GK" ascii //weight: 2
        $x_2_5 = "ikOeAKscLmWyGnfhjmK" ascii //weight: 2
        $x_2_6 = "CreateSuspendedProcess" ascii //weight: 2
        $x_2_7 = "WriteHeaders" ascii //weight: 2
        $x_1_8 = "System.Net.Http" ascii //weight: 1
        $x_1_9 = "ZwUnmapViewOfSection" ascii //weight: 1
        $x_1_10 = "SetThreadContext" ascii //weight: 1
        $x_1_11 = "CreateProcess" ascii //weight: 1
        $x_1_12 = "WriteProcessMemory" ascii //weight: 1
        $x_1_13 = "FromBase64String" ascii //weight: 1
        $x_1_14 = "CreateDecryptor" ascii //weight: 1
        $x_1_15 = "RegisterTaskDefinition" ascii //weight: 1
        $x_1_16 = "VirtualAllocEx" ascii //weight: 1
        $x_1_17 = "GetThreadContext" ascii //weight: 1
        $x_1_18 = "ResumeThread" ascii //weight: 1
        $x_1_19 = "CloseHandle" ascii //weight: 1
        $x_1_20 = "get_UserName" ascii //weight: 1
        $x_1_21 = "Virtual" ascii //weight: 1
        $x_1_22 = "Protect" ascii //weight: 1
        $x_1_23 = "is tampered" ascii //weight: 1
        $x_1_24 = "_TASK_LOGON_TYPE" ascii //weight: 1
        $x_1_25 = "Microsoft.Win32.TaskScheduler.dll" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Lausivloader_EZ_2147979762_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Lausivloader.EZ!MTB"
        threat_id = "2147979762"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Lausivloader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_6_1 = "006#5o6&qr1V" ascii //weight: 6
        $x_4_2 = "ChaveSecretaGlobal" ascii //weight: 4
        $x_2_3 = "DescriptografarEntradas" ascii //weight: 2
        $x_1_4 = "Win32.RMP" ascii //weight: 1
        $x_1_5 = "Met_" ascii //weight: 1
        $x_1_6 = "Cls_" ascii //weight: 1
        $x_1_7 = "System.Net.Http" ascii //weight: 1
        $x_1_8 = "FromBase64String" ascii //weight: 1
        $x_1_9 = "CreateDecryptor" ascii //weight: 1
        $x_1_10 = "RegisterTaskDefinition" ascii //weight: 1
        $x_1_11 = "TASK_LOGON_INTERACTIVE_TOKEN_OR_PASSWORD" ascii //weight: 1
        $x_1_12 = "get_UserName" ascii //weight: 1
        $x_1_13 = "Virtual" ascii //weight: 1
        $x_1_14 = "Protect" ascii //weight: 1
        $x_1_15 = "Alloc" ascii //weight: 1
        $x_1_16 = "Write" ascii //weight: 1
        $x_1_17 = "Process" ascii //weight: 1
        $x_1_18 = "Memory" ascii //weight: 1
        $x_1_19 = "ResourceA" ascii //weight: 1
        $x_1_20 = "_TASK_LOGON_TYPE" ascii //weight: 1
        $x_1_21 = "Microsoft.Win32.TaskScheduler.dll" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Lausivloader_EZ_2147979762_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Lausivloader.EZ!MTB"
        threat_id = "2147979762"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Lausivloader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "28"
        strings_accuracy = "High"
    strings:
        $x_4_1 = "$eea0cbc0-6200-42c6-a276-2327dbd88405" ascii //weight: 4
        $x_4_2 = "2DaojOttGvKcxkwf0r.n2FXZFiwL9hdVCP0MV" ascii //weight: 4
        $x_4_3 = "f7lY7ImhGuxDqN1I00.6AFxxMJ2gBrTUwSQfa" ascii //weight: 4
        $x_1_4 = "System.Net.Http" ascii //weight: 1
        $x_1_5 = "CreateDecryptor" ascii //weight: 1
        $x_1_6 = "RegisterTaskDefinition" ascii //weight: 1
        $x_1_7 = "get_UserName" ascii //weight: 1
        $x_1_8 = "VirtualAllocEx" ascii //weight: 1
        $x_1_9 = "WriteProcessMemory" ascii //weight: 1
        $x_1_10 = "SetThreadContext" ascii //weight: 1
        $x_1_11 = "GetThreadContext" ascii //weight: 1
        $x_1_12 = "ResumeThread" ascii //weight: 1
        $x_1_13 = "CloseHandle" ascii //weight: 1
        $x_1_14 = "Debugger Detected" ascii //weight: 1
        $x_1_15 = "FromBase64String" ascii //weight: 1
        $x_1_16 = "TASK_TRIGGER_REGISTRATION" ascii //weight: 1
        $x_1_17 = "ResourceA" ascii //weight: 1
        $x_1_18 = "is tampered" ascii //weight: 1
        $x_1_19 = "Microsoft.Win32.TaskScheduler.dll" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Lausivloader_EZ_2147979762_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Lausivloader.EZ!MTB"
        threat_id = "2147979762"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Lausivloader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "33"
        strings_accuracy = "High"
    strings:
        $x_4_1 = "ChaveSecretaGlobal" ascii //weight: 4
        $x_2_2 = "DescriptografarEntradas" ascii //weight: 2
        $x_2_3 = "ConfiguracaoDescriptografia" ascii //weight: 2
        $x_2_4 = "ModernInjection" ascii //weight: 2
        $x_2_5 = "CreateSuspendedProcess" ascii //weight: 2
        $x_2_6 = "ProcessLoaderModern" ascii //weight: 2
        $x_2_7 = "Win32.RMP" ascii //weight: 2
        $x_1_8 = "System.Net.Http" ascii //weight: 1
        $x_1_9 = "FromBase64String" ascii //weight: 1
        $x_1_10 = "CreateDecryptor" ascii //weight: 1
        $x_1_11 = "RegisterTaskDefinition" ascii //weight: 1
        $x_1_12 = "TASK_LOGON_INTERACTIVE_TOKEN_OR_PASSWORD" ascii //weight: 1
        $x_1_13 = "get_UserName" ascii //weight: 1
        $x_1_14 = "VirtualAllocEx" ascii //weight: 1
        $x_1_15 = "Protect" ascii //weight: 1
        $x_1_16 = "WriteProcessMemory" ascii //weight: 1
        $x_1_17 = "ZwUnmapViewOfSection" ascii //weight: 1
        $x_1_18 = "SetThreadContext" ascii //weight: 1
        $x_1_19 = "CreateProcessW" ascii //weight: 1
        $x_1_20 = "_TASK_LOGON_TYPE" ascii //weight: 1
        $x_1_21 = "GetThreadContext" ascii //weight: 1
        $x_1_22 = "ResumeThread" ascii //weight: 1
        $x_1_23 = "CloseHandle" ascii //weight: 1
        $x_1_24 = "Microsoft.Win32.TaskScheduler.dll" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Lausivloader_RZ_2147980240_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Lausivloader.RZ!MTB"
        threat_id = "2147980240"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Lausivloader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_6_1 = "006#5o6&qr1V" ascii //weight: 6
        $x_4_2 = "ChaveSecretaGlobal" ascii //weight: 4
        $x_2_3 = "DescriptografarEntradas" ascii //weight: 2
        $x_2_4 = "ConfiguracaoDescriptografia" ascii //weight: 2
        $x_1_5 = "System.Net.Http" ascii //weight: 1
        $x_1_6 = "CreateDecryptor" ascii //weight: 1
        $x_1_7 = "RegisterTaskDefinition" ascii //weight: 1
        $x_1_8 = "get_UserName" ascii //weight: 1
        $x_1_9 = "FromBase64String" ascii //weight: 1
        $x_1_10 = "Microsoft.Win32.TaskScheduler.dll" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Lausivloader_RZ_2147980240_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Lausivloader.RZ!MTB"
        threat_id = "2147980240"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Lausivloader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_6_1 = "006#5o6&qr1V" ascii //weight: 6
        $x_4_2 = "ChaveSecretaGlobal" ascii //weight: 4
        $x_2_3 = "DescriptografarEntradas" ascii //weight: 2
        $x_2_4 = "ConfiguracaoDescriptografia" ascii //weight: 2
        $x_1_5 = "Win32.RMP" ascii //weight: 1
        $x_1_6 = "System.Net.Http" ascii //weight: 1
        $x_1_7 = "FromBase64String" ascii //weight: 1
        $x_1_8 = "CreateDecryptor" ascii //weight: 1
        $x_1_9 = "RegisterTaskDefinition" ascii //weight: 1
        $x_1_10 = "TASK_LOGON_INTERACTIVE_TOKEN_OR_PASSWORD" ascii //weight: 1
        $x_1_11 = "get_UserName" ascii //weight: 1
        $x_1_12 = "Virtual" ascii //weight: 1
        $x_1_13 = "Protect" ascii //weight: 1
        $x_1_14 = "Alloc" ascii //weight: 1
        $x_1_15 = "Write" ascii //weight: 1
        $x_1_16 = "Process" ascii //weight: 1
        $x_1_17 = "Memory" ascii //weight: 1
        $x_1_18 = "ResourceA" ascii //weight: 1
        $x_1_19 = "_TASK_LOGON_TYPE" ascii //weight: 1
        $x_1_20 = "Microsoft.Win32.TaskScheduler.dll" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Lausivloader_KK_2147980576_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Lausivloader.KK!MTB"
        threat_id = "2147980576"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Lausivloader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "ConfiguracaoDescriptografia" ascii //weight: 5
        $x_4_2 = "ChaveSecretaGlobal" ascii //weight: 4
        $x_3_3 = "DescriptografarEntradas" ascii //weight: 3
        $x_2_4 = "006#5o6&qr1V" wide //weight: 2
        $x_1_5 = "Win32.RMP" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Lausivloader_VZ_2147980666_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Lausivloader.VZ!MTB"
        threat_id = "2147980666"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Lausivloader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "25"
        strings_accuracy = "High"
    strings:
        $x_6_1 = "Win32.RMP" ascii //weight: 6
        $x_4_2 = "ChaveSecretaGlobal" ascii //weight: 4
        $x_2_3 = "DescriptografarEntradas" ascii //weight: 2
        $x_2_4 = "ConfiguracaoDescriptografia" ascii //weight: 2
        $x_1_5 = "System.Net.Http" ascii //weight: 1
        $x_1_6 = "FromBase64String" ascii //weight: 1
        $x_1_7 = "CreateDecryptor" ascii //weight: 1
        $x_1_8 = "RegisterTaskDefinition" ascii //weight: 1
        $x_1_9 = "TASK_LOGON INTERACTIVE TOKEN OR PASSWORD" ascii //weight: 1
        $x_1_10 = "get_UserName" ascii //weight: 1
        $x_1_11 = "Protect" ascii //weight: 1
        $x_1_12 = "Process" ascii //weight: 1
        $x_1_13 = "Memory" ascii //weight: 1
        $x_1_14 = "TASK LOGON_TYPE" ascii //weight: 1
        $x_1_15 = "Microsoft.Win32.TaskScheduler.dll" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Lausivloader_TZ_2147981066_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Lausivloader.TZ!MTB"
        threat_id = "2147981066"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Lausivloader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "33"
        strings_accuracy = "High"
    strings:
        $x_6_1 = "Amoeba" ascii //weight: 6
        $x_4_2 = "Cadeira" ascii //weight: 4
        $x_4_3 = "$eea0cbc0-6200-42c6-a276-2327dbd88405" ascii //weight: 4
        $x_1_4 = "Virtual" ascii //weight: 1
        $x_1_5 = "Alloc" ascii //weight: 1
        $x_1_6 = "Write" ascii //weight: 1
        $x_1_7 = "Process" ascii //weight: 1
        $x_1_8 = "Memory" ascii //weight: 1
        $x_1_9 = "Protect" ascii //weight: 1
        $x_1_10 = "Close" ascii //weight: 1
        $x_1_11 = "Handle" ascii //weight: 1
        $x_1_12 = "kernel" ascii //weight: 1
        $x_1_13 = "32.dll" ascii //weight: 1
        $x_1_14 = "ResourceA" ascii //weight: 1
        $x_1_15 = "get_UserName" ascii //weight: 1
        $x_1_16 = "RegisterTaskDefinition" ascii //weight: 1
        $x_1_17 = "System.Net.Http" ascii //weight: 1
        $x_1_18 = "CreateDecryptor" ascii //weight: 1
        $x_1_19 = "Debugger Detected" ascii //weight: 1
        $x_1_20 = "FromBase64String" ascii //weight: 1
        $x_1_21 = "TASK_TRIGGER_REGISTRATION" ascii //weight: 1
        $x_1_22 = "Microsoft.Win32.TaskScheduler.dll" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Lausivloader_JZ_2147981202_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Lausivloader.JZ!MTB"
        threat_id = "2147981202"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Lausivloader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "27"
        strings_accuracy = "High"
    strings:
        $x_6_1 = "006#5o6&qr1V" ascii //weight: 6
        $x_6_2 = "Amoeba" ascii //weight: 6
        $x_4_3 = "Cadeira" ascii //weight: 4
        $x_4_4 = "$eea0cbc0-6200-42c6-a276-2327dbd88405" ascii //weight: 4
        $x_1_5 = "FromBase64String" ascii //weight: 1
        $x_1_6 = "TASK_TRIGGER_REGISTRATION" ascii //weight: 1
        $x_1_7 = "CreateDecryptor" ascii //weight: 1
        $x_1_8 = "get_UserName" ascii //weight: 1
        $x_1_9 = "RegisterTaskDefinition" ascii //weight: 1
        $x_1_10 = "System.Net.Http" ascii //weight: 1
        $x_1_11 = "Microsoft.Win32.TaskScheduler.dll" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Lausivloader_YZ_2147981270_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Lausivloader.YZ!MTB"
        threat_id = "2147981270"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Lausivloader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "32"
        strings_accuracy = "High"
    strings:
        $x_6_1 = "Amoeba" ascii //weight: 6
        $x_4_2 = "Cadeira" ascii //weight: 4
        $x_4_3 = "$eea0cbc0-6200-42c6-a276-2327dbd88405" ascii //weight: 4
        $x_1_4 = "Virtual" ascii //weight: 1
        $x_1_5 = "Alloc" ascii //weight: 1
        $x_1_6 = "Write" ascii //weight: 1
        $x_1_7 = "Process" ascii //weight: 1
        $x_1_8 = "Memory" ascii //weight: 1
        $x_1_9 = "Protect" ascii //weight: 1
        $x_1_10 = "Close" ascii //weight: 1
        $x_1_11 = "Handle" ascii //weight: 1
        $x_1_12 = "kernel" ascii //weight: 1
        $x_1_13 = "32.dll" ascii //weight: 1
        $x_1_14 = "ResourceA" ascii //weight: 1
        $x_1_15 = "get_UserName" ascii //weight: 1
        $x_1_16 = "RegisterTaskDefinition" ascii //weight: 1
        $x_1_17 = "System.Net.Http" ascii //weight: 1
        $x_1_18 = "CreateDecryptor" ascii //weight: 1
        $x_1_19 = "FromBase64String" ascii //weight: 1
        $x_1_20 = "TASK_TRIGGER_REGISTRATION" ascii //weight: 1
        $x_1_21 = "Microsoft.Win32.TaskScheduler.dll" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Lausivloader_TU_2147981628_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Lausivloader.TU!MTB"
        threat_id = "2147981628"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Lausivloader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_7_1 = "$eea0cbc0-6200-42c6-a276-2327dbd88405" ascii //weight: 7
        $x_1_2 = "System.Net.Http" ascii //weight: 1
        $x_1_3 = "CreateDecryptor" ascii //weight: 1
        $x_1_4 = "RegisterTaskDefinition" ascii //weight: 1
        $x_1_5 = "VirtualAllocEx" ascii //weight: 1
        $x_1_6 = "WriteProcessMemory" ascii //weight: 1
        $x_1_7 = "SetThreadContext" ascii //weight: 1
        $x_1_8 = "GetThreadContext" ascii //weight: 1
        $x_1_9 = "ResumeThread" ascii //weight: 1
        $x_1_10 = "CloseHandle" ascii //weight: 1
        $x_1_11 = "FromBase64String" ascii //weight: 1
        $x_1_12 = "TASK_TRIGGER_REGISTRATION" ascii //weight: 1
        $x_1_13 = "ResourceA" ascii //weight: 1
        $x_1_14 = "Microsoft.Win32.TaskScheduler.dll" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Lausivloader_TU_2147981628_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Lausivloader.TU!MTB"
        threat_id = "2147981628"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Lausivloader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "24"
        strings_accuracy = "High"
    strings:
        $x_6_1 = "$eea0cbc0-6200-42c6-a276-2327dbd88405" ascii //weight: 6
        $x_4_2 = "FbZwYyPFR96kKd0hjg.55RBI7iuBwy7iah9no" ascii //weight: 4
        $x_1_3 = "System.Net.Http" ascii //weight: 1
        $x_1_4 = "CreateDecryptor" ascii //weight: 1
        $x_1_5 = "RegisterTaskDefinition" ascii //weight: 1
        $x_1_6 = "get_UserName" ascii //weight: 1
        $x_1_7 = "VirtualAllocEx" ascii //weight: 1
        $x_1_8 = "WriteProcessMemory" ascii //weight: 1
        $x_1_9 = "SetThreadContext" ascii //weight: 1
        $x_1_10 = "GetThreadContext" ascii //weight: 1
        $x_1_11 = "ResumeThread" ascii //weight: 1
        $x_1_12 = "CloseHandle" ascii //weight: 1
        $x_1_13 = "FromBase64String" ascii //weight: 1
        $x_1_14 = "TASK_TRIGGER_REGISTRATION" ascii //weight: 1
        $x_1_15 = "ResourceA" ascii //weight: 1
        $x_1_16 = "Microsoft.Win32.TaskScheduler.dll" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Lausivloader_YU_2147982012_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Lausivloader.YU!MTB"
        threat_id = "2147982012"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Lausivloader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_6_1 = "$eea0cbc0-6200-42c6-a276-2327dbd88405" ascii //weight: 6
        $x_1_2 = "System.Net.Http" ascii //weight: 1
        $x_1_3 = "CreateDecryptor" ascii //weight: 1
        $x_1_4 = "RegisterTaskDefinition" ascii //weight: 1
        $x_1_5 = "get_UserName" ascii //weight: 1
        $x_1_6 = "VirtualAllocEx" ascii //weight: 1
        $x_1_7 = "WriteProcessMemory" ascii //weight: 1
        $x_1_8 = "SetThreadContext" ascii //weight: 1
        $x_1_9 = "GetThreadContext" ascii //weight: 1
        $x_1_10 = "ResumeThread" ascii //weight: 1
        $x_1_11 = "CloseHandle" ascii //weight: 1
        $x_1_12 = "FromBase64String" ascii //weight: 1
        $x_1_13 = "TASK_TRIGGER_REGISTRATION" ascii //weight: 1
        $x_1_14 = "ResourceA" ascii //weight: 1
        $x_1_15 = "Microsoft.Win32.TaskScheduler.dll" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Lausivloader_YR_2147982791_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Lausivloader.YR!MTB"
        threat_id = "2147982791"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Lausivloader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "23"
        strings_accuracy = "High"
    strings:
        $x_6_1 = "$eea0cbc0-6200-42c6-a276-2327dbd88405" ascii //weight: 6
        $x_1_2 = "Virtual" ascii //weight: 1
        $x_1_3 = "Alloc" ascii //weight: 1
        $x_1_4 = "Write" ascii //weight: 1
        $x_1_5 = "Process" ascii //weight: 1
        $x_1_6 = "Memory" ascii //weight: 1
        $x_1_7 = "Protect" ascii //weight: 1
        $x_1_8 = "Close" ascii //weight: 1
        $x_1_9 = "Handle" ascii //weight: 1
        $x_1_10 = "kernel32" ascii //weight: 1
        $x_1_11 = "ResourceA" ascii //weight: 1
        $x_1_12 = "get_UserName" ascii //weight: 1
        $x_1_13 = "RegisterTaskDefinition" ascii //weight: 1
        $x_1_14 = "System.Net.Http" ascii //weight: 1
        $x_1_15 = "CreateDecryptor" ascii //weight: 1
        $x_1_16 = "FromBase64String" ascii //weight: 1
        $x_1_17 = "TASK_TRIGGER_REGISTRATION" ascii //weight: 1
        $x_1_18 = "Microsoft.Win32.TaskScheduler.dll" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Lausivloader_NZ_2147984952_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Lausivloader.NZ!MTB"
        threat_id = "2147984952"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Lausivloader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "24"
        strings_accuracy = "High"
    strings:
        $x_4_1 = "ExecutarMetodoVAI" ascii //weight: 4
        $x_2_2 = "nomedoarquivo" ascii //weight: 2
        $x_2_3 = "caminhovbs" ascii //weight: 2
        $x_2_4 = {65 78 74 65 6e c3 a7 61 6f 00}  //weight: 2, accuracy: High
        $x_1_5 = "VirtualMachineDetector" ascii //weight: 1
        $x_1_6 = "Wow64SetThreadContext_API" ascii //weight: 1
        $x_1_7 = "CreateDecryptor" ascii //weight: 1
        $x_1_8 = "RegisterTaskDefinition" ascii //weight: 1
        $x_1_9 = "VirtualAllocEx" ascii //weight: 1
        $x_1_10 = "WriteProcessMemory" ascii //weight: 1
        $x_1_11 = "SetThreadContext" ascii //weight: 1
        $x_1_12 = "GetThreadContext" ascii //weight: 1
        $x_1_13 = "ResumeThread" ascii //weight: 1
        $x_1_14 = "CloseHandle" ascii //weight: 1
        $x_1_15 = "FromBase64String" ascii //weight: 1
        $x_1_16 = "ResourceA" ascii //weight: 1
        $x_1_17 = "get_UserName" ascii //weight: 1
        $x_1_18 = "Microsoft.Win32.TaskScheduler.dll" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Lausivloader_PT_2147985657_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Lausivloader.PT!MTB"
        threat_id = "2147985657"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Lausivloader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {00 14 11 0a 7e ?? 00 00 0a 7e ?? 00 00 0a 17 1a 7e ?? 00 00 0a 11 0b 11 06 11 07}  //weight: 5, accuracy: Low
        $x_2_2 = "This assembly is protected by an unregistered version of Eziriz's \".NET Reactor\"! This assembly won't further work" ascii //weight: 2
        $x_1_3 = "Provides a single assembly wrapper for the Windows Task Scheduler" ascii //weight: 1
        $x_1_4 = "CreateDecryptor" ascii //weight: 1
        $x_1_5 = "VirtualAllocEx" ascii //weight: 1
        $x_1_6 = "WriteProcessMemory" ascii //weight: 1
        $x_1_7 = "get_UserName" ascii //weight: 1
        $x_1_8 = "ZwUnmapViewOfSection" ascii //weight: 1
        $x_1_9 = "SetThreadContext" ascii //weight: 1
        $x_1_10 = "GetThreadContext" ascii //weight: 1
        $x_1_11 = "ResumeThread" ascii //weight: 1
        $x_1_12 = "CloseHandle" ascii //weight: 1
        $x_1_13 = "FromBase64String" ascii //weight: 1
        $x_1_14 = "ResourceA" ascii //weight: 1
        $x_1_15 = "Microsoft.Win32.TaskScheduler.dll" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Lausivloader_ET_2147985676_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Lausivloader.ET!MTB"
        threat_id = "2147985676"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Lausivloader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "13"
        strings_accuracy = "High"
    strings:
        $x_3_1 = {08 09 02 09 91 06 09 07 5d 91 61 d2 9c 11 06}  //weight: 3, accuracy: High
        $x_2_2 = "abba.dat" ascii //weight: 2
        $x_2_3 = "stub.exe" ascii //weight: 2
        $x_2_4 = "wada.dat" ascii //weight: 2
        $x_2_5 = "installer.exe" ascii //weight: 2
        $x_1_6 = "https://ipinfo.io/country" ascii //weight: 1
        $x_1_7 = "WriteAllBytes" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Lausivloader_FT_2147985743_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Lausivloader.FT!MTB"
        threat_id = "2147985743"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Lausivloader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "13"
        strings_accuracy = "High"
    strings:
        $x_3_1 = {08 09 02 09 91 06 09 07 5d 91 61 d2 9c 00 09 17 58 0d}  //weight: 3, accuracy: High
        $x_3_2 = {00 08 09 02 09 91 06 09 07 5d 91 61 d2 9c}  //weight: 3, accuracy: High
        $x_2_3 = "abba.dat" ascii //weight: 2
        $x_2_4 = "stub.exe" ascii //weight: 2
        $x_2_5 = "wada.dat" ascii //weight: 2
        $x_2_6 = "installer.exe" ascii //weight: 2
        $x_1_7 = "https://ipinfo.io/country" ascii //weight: 1
        $x_1_8 = "WriteAllBytes" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_3_*) and 4 of ($x_2_*) and 2 of ($x_1_*))) or
            ((2 of ($x_3_*) and 3 of ($x_2_*) and 1 of ($x_1_*))) or
            ((2 of ($x_3_*) and 4 of ($x_2_*))) or
            (all of ($x*))
        )
}

rule Trojan_MSIL_Lausivloader_ZT_2147985744_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Lausivloader.ZT!MTB"
        threat_id = "2147985744"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Lausivloader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "18"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {14 11 0a 7e ?? 00 00 0a 7e ?? 00 00 0a 17 1a 7e ?? 00 00 0a 11 0b 11 06 11 07 28}  //weight: 5, accuracy: Low
        $x_1_2 = "Provides a single assembly wrapper for the Windows Task Scheduler" ascii //weight: 1
        $x_1_3 = "CreateDecryptor" ascii //weight: 1
        $x_1_4 = "VirtualAllocEx" ascii //weight: 1
        $x_1_5 = "WriteProcessMemory" ascii //weight: 1
        $x_1_6 = "get_UserName" ascii //weight: 1
        $x_1_7 = "ZwUnmapViewOfSection" ascii //weight: 1
        $x_1_8 = "SetThreadContext" ascii //weight: 1
        $x_1_9 = "GetThreadContext" ascii //weight: 1
        $x_1_10 = "ResumeThread" ascii //weight: 1
        $x_1_11 = "CloseHandle" ascii //weight: 1
        $x_1_12 = "FromBase64String" ascii //weight: 1
        $x_1_13 = "ResourceA" ascii //weight: 1
        $x_1_14 = "Microsoft.Win32.TaskScheduler.dll" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

