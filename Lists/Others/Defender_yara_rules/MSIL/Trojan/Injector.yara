rule Trojan_MSIL_Injector_W_2147711338_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.W!bit"
        threat_id = "2147711338"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "bit: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {08 07 8e b7 5d 0d 02 08 02 08 91 07 09 91 61 9c 08 17 58 0c}  //weight: 2, accuracy: High
        $x_2_2 = "INSERT INTO employee(Employee Name, IC Number, HP Number, Address) Values ('" wide //weight: 2
        $x_1_3 = "c:\\test\\Contacts.txt" wide //weight: 1
        $x_1_4 = "c:\\test\\ContactsReport.txt" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((2 of ($x_2_*) and 1 of ($x_1_*))) or
            (all of ($x*))
        )
}

rule Trojan_MSIL_Injector_W_2147711466_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.W"
        threat_id = "2147711466"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {02 25 0d 2c 05 09 8e 69 2d 05 16 e0 0a 2b 08 09 16 8f ?? 00 00 01 0a 28 ?? 00 00 06 25 13 04 2c 06 11 04 8e 69 2d 05 16 e0 0b 2b 09 11 04 16 8f ?? 00 00 01 0b 16 0c 2b 1d 06 d3 08 58 06 d3 08 58 47 07 d3 08 28 ?? 00 00 06 8e 69 5d 58 47 61 d2 52 08 17 58 0c 08 02 8e 69 32 dd 16 e0 0a 16 e0 0b 2a}  //weight: 1, accuracy: Low
        $x_1_2 = {06 19 5a 19 33 17 02 7b 03 00 00 04 74 ?? 00 00 01 6f ?? 00 00 0a 06 9a 28 ?? 00 00 06 06 17 58 0a 06 18 32}  //weight: 1, accuracy: Low
        $x_1_3 = {13 04 16 13 05 2b 5c 11 04 11 05 9a 0c 08 6f ?? 00 00 0a 6f ?? 00 00 0a 1e 33 42 08 6f ?? 00 00 0a 8e 69 17 33 37 08 6f ?? 00 00 0a 16 9a 6f ?? 00 00 0a d0 ?? 00 00 01 28 ?? 00 00 0a 33 1e 08 07 17 8d 01 00 00 01 13 06 11 06 16 03 a2 11 06}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_Y_2147711467_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.Y"
        threat_id = "2147711467"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {02 28 0e 00 00 0a 02 22 00 00 c0 40 22 00 00 50 41 73 0f 00 00 0a 28 10 00 00 0a 02 17 28 11 00 00 0a 02 20 1b 01 00 00 1f 34 73 12 00 00 0a 28 13 00 00 0a 02 72 09 00 00 70 28 14 00 00 0a 02 16 28 15 00 00 0a 02 72}  //weight: 1, accuracy: High
        $x_1_2 = {7e 07 00 00 04 25 0d 2c 05 09 8e 69 2d 05 16 e0 0a 2b 08 09 16 8f 18 00 00 01 0a 7e 06 00 00 04 25 13 04 2c 06 11 04 8e 69 2d 05 16 e0 0b 2b 09 11 04 16 8f 18 00 00 01 0b 16 0c 2b 1d 06 d3 08 58 06 d3 08 58 47 07 d3}  //weight: 1, accuracy: High
        $x_1_3 = {04 6f 1b 00 00 0a 8e 69 0a 16 0b 2b 4f 04 6f 1b 00 00 0a 07 9a 0c 08 6f 1d 00 00 0a 72 ?? 00 00 70 28 1e 00 00 0a 2c 30 08 6f 1f 00 00 0a 8e 69 17 33 25 08 6f 1f 00 00 0a 16 9a 6f}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_Z_2147711523_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.Z"
        threat_id = "2147711523"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {02 25 0d 2c 05 09 8e 69 2d 05 16 e0 0a 2b 08 09 16 8f ?? 00 00 01 0a 28 ?? 00 00 06 25 13 04 2c 06 11 04 8e 69 2d 05 16 e0 0b 2b 09 11 04 16 8f ?? 00 00 01 0b 16 0c 2b 1d 06 d3 08 58 06 d3 08 58 47 07 d3 08 28 ?? 00 00 06 8e 69 5d 58 47 61 d2 52 08 17 58 0c 08 02 8e 69 32 dd 16 e0 0a 16 e0 0b 2a}  //weight: 1, accuracy: Low
        $x_1_2 = {09 11 04 9a 0b 07 6f ?? 00 00 0a 6f ?? 00 00 0a 1a 33 ?? 07 6f ?? 00 00 0a 16 9a 6f ?? 00 00 0a d0 01 00 00 1b 28 ?? 00 00 0a 33}  //weight: 1, accuracy: Low
        $x_1_3 = {06 19 5a 19 33 17 02 7b 03 00 00 04 74 ?? 00 00 01 6f ?? 00 00 0a 06 9a 28 ?? 00 00 06 06 17 58 0a 06 18 32}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_Y_2147711573_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.Y!bit"
        threat_id = "2147711573"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "bit: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {4d 00 6f 00 5f 00 6e 00 69 00 2e 00 50 00 6e 00 67 00 [0-16] 4b 00 69 00 6d 00 5f 00 4f 00 2e 00 50 00 6e 00 67 00 [0-16] 4c 00 6f 00 61 00 64 00}  //weight: 1, accuracy: Low
        $x_1_2 = {8e b7 17 da 11 04 da 02 11 04 91 ?? 61 ?? 11 04 ?? 8e b7 5d 91 61 9c 11 04 17 d6 13 04}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_SA_2147712468_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.SA!bit"
        threat_id = "2147712468"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "bit: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = "jiaowupaike" ascii //weight: 1
        $x_2_2 = {08 09 1e 58 91 08 09 91 1a 58 33 ?? 08 09 1c 58 91 08 09 91 19 58 33 ?? 08 09 18 58 91 08 09 91 17 58 33 ?? 08 09 1a 58 91 08 09 91 18 58 33 ?? 16 13 04}  //weight: 2, accuracy: Low
        $x_2_3 = {06 11 04 08 18 11 04 5a 09 58 1f 0a 58 91 08 09 1b 58 91 [0-5] 61 d2 9c}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_SB_2147712627_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.SB!bit"
        threat_id = "2147712627"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "bit: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {91 08 1b 58 07 8e 69 58 [0-4] 5f 63 20 ff 00 00 00 5f d2 61 d2 9c}  //weight: 1, accuracy: Low
        $x_1_2 = "A3dq3dee54f" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_SC_2147716530_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.SC!bit"
        threat_id = "2147716530"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "bit: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {09 20 ff 00 00 00 5f d2 13 [0-128] 7e ?? 00 00 04 ?? ?? 11 ?? 61 d2 9c [0-3] 58}  //weight: 1, accuracy: Low
        $x_1_2 = {46 00 6f 00 72 00 6d 00 31 00 ?? ?? 53 00 69 00 73 00 74 00 69 00 6d 00 65 00 74 00 6f 00 20 00 49 00 6e 00 63 00}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_SF_2147716649_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.SF!bit"
        threat_id = "2147716649"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "bit: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {7e 09 00 00 04 06 1f ?? 5d 91 07 1f 1f 5f 63 0d 09 20 ff 00 00 00 5f d2 13 04 7e 08 00 00 04 06 08 11 04 61 d2 9c 06 17 58 0a}  //weight: 1, accuracy: Low
        $x_1_2 = "Sistimeto coudn't load the sistem" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_SG_2147716904_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.SG!bit"
        threat_id = "2147716904"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "bit: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "FruitDeMer.key_zebi.wbp" wide //weight: 1
        $x_1_2 = "FruitDeMer.ressource_zebi.wbp" wide //weight: 1
        $x_1_3 = "sormomou1" ascii //weight: 1
        $x_1_4 = "$3c14b5a4-9d4e-43bd-82da-381bc782a68a" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_SH_2147716958_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.SH!bit"
        threat_id = "2147716958"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "bit: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = "Mitten" wide //weight: 1
        $x_1_2 = "Virto" wide //weight: 1
        $x_1_3 = {06 1b 58 7e [0-6] 8e 69 58 ?? 7e [0-7] 91 ?? 7e [0-7] 1f 1d 5d 91 ?? 1f 1f 5f 63 ?? ?? 28 [0-6] 13 04 7e [0-8] 11 04 28 [0-6] 9c}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_SI_2147717113_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.SI!bit"
        threat_id = "2147717113"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "bit: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = "Powered by SmartAssembly" ascii //weight: 1
        $x_1_2 = {23 00 66 00 6f 00 6c 00 64 00 65 00 72 00 23 00 5c 00 [0-32] 2e 00 62 00 61 00 74 00}  //weight: 1, accuracy: Low
        $x_1_3 = {25 00 61 00 70 00 70 00 64 00 61 00 74 00 61 00 25 00 5c 00 4d 00 69 00 63 00 72 00 6f 00 73 00 6f 00 66 00 74 00 5c 00 57 00 69 00 6e 00 64 00 6f 00 77 00 73 00 5c 00 53 00 74 00 61 00 72 00 74 00 20 00 4d 00 65 00 6e 00 75 00 5c 00 50 00 72 00 6f 00 67 00 72 00 61 00 6d 00 73 00 5c 00 53 00 74 00 61 00 72 00 74 00 75 00 70 00 5c 00 [0-32] 2e 00 65 00 78 00 65 00}  //weight: 1, accuracy: Low
        $x_1_4 = {23 00 66 00 6f 00 6c 00 64 00 65 00 72 00 23 00 5c 00 [0-32] 2e 00 65 00 78 00 65 00 23 00 3a 00 5a 00 6f 00 6e 00 65 00 2e 00 49 00 64 00 65 00 6e 00 74 00 69 00 66 00 69 00 65 00 72 00}  //weight: 1, accuracy: Low
        $x_1_5 = {25 00 74 00 65 00 6d 00 70 00 25 00 5c 00 23 00 66 00 6f 00 6c 00 64 00 65 00 72 00 23 00 5c 00 [0-32] 2e 00 65 00 78 00 65 00 23 00 22 00 20 00 2f 00 66 00}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_SJ_2147717384_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.SJ!bit"
        threat_id = "2147717384"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "bit: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = "lost your game" wide //weight: 1
        $x_1_2 = {4c 00 6f 00 73 00 74 00 [0-16] 50 00 6c 00 61 00 79 00 [0-16] 57 00 69 00 6e 00}  //weight: 1, accuracy: Low
        $x_1_3 = {06 11 04 06 11 04 91 ?? 11 04 07 5d 91 61 9c 11 04 17 d6 13 04}  //weight: 1, accuracy: Low
        $x_1_4 = {02 03 04 16 04 8e b7 28 3a 00 00 0a 06 2a}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_SN_2147717906_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.SN!bit"
        threat_id = "2147717906"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "bit: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {08 1f 1d 5d 91 09 1f 1f 5f 63 13 05 11 05 28 ?? ?? ?? ?? 13 06 07 08 11 04 11 06 28 ?? ?? ?? ?? 9c 08 17 58 0c}  //weight: 2, accuracy: Low
        $x_1_2 = "Jospek" wide //weight: 1
        $x_1_3 = "GuvtHkikdRynWSroDuCwKGxdywAGu" wide //weight: 1
        $x_1_4 = "aJEpUjMbXGxAFSI12hZ408PQzLGsoTCUUQO29AaU" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_2_*) and 2 of ($x_1_*))) or
            (all of ($x*))
        )
}

rule Trojan_MSIL_Injector_SO_2147717909_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.SO!bit"
        threat_id = "2147717909"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "bit: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {5f d8 06 1e 63 d6 0a 08 1d d6 07 20 ff 00 00 00 5f d8 07 1e 63 d6 0b 06 1e 62 07 d6 20 ff 00 00 00 5f 0c 11 04 11 06 02 11 06 91 08 b4 61}  //weight: 1, accuracy: High
        $x_1_2 = {47 5a 69 70 53 74 72 65 61 6d 00 53 79 73 74 65 6d 2e 49 4f 2e 43 6f 6d 70 72 65 73 73 69 6f 6e 00}  //weight: 1, accuracy: High
        $x_1_3 = {53 65 76 65 6e 5a 69 70 48 65 6c 70 65 72 00 53 65 76 65 6e 5a 69 70 2e 43 6f 6d 70 72 65 73 73 69 6f 6e 2e 4c 5a 4d 41 00}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_SM_2147717913_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.SM!bit"
        threat_id = "2147717913"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "bit: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {45 00 6e 00 2d 00 69 00 6e 00 74 00 [0-16] 74 00 72 00 79 00 50 00 6f 00}  //weight: 1, accuracy: Low
        $x_1_2 = "ehehehehey" wide //weight: 1
        $x_1_3 = "gabbermerda" ascii //weight: 1
        $x_1_4 = {09 11 0b 09 11 0b 91 11 ?? 11 0b 11 04 5d 91 61 9c 11 0b 17 d6 13 0b}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_SQ_2147719215_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.SQ!bit"
        threat_id = "2147719215"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "bit: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "System halted" wide //weight: 1
        $x_1_2 = {56 65 72 69 66 69 63 61 74 6f 72 00 62 6c 75 72 00 62 00}  //weight: 1, accuracy: High
        $x_1_3 = "Exists in the current dir of the system" wide //weight: 1
        $x_1_4 = {07 91 06 61 d2 9c 07 17 58 0b}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_SS_2147721717_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.SS!bit"
        threat_id = "2147721717"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "bit: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {6d 00 61 00 74 00 61 00 32 00 2e 00 62 00 61 00 74 00 [0-32] 64 00 61 00 73 00 69 00 6f 00 68 00 6e 00 64 00 61 00 73 00 64 00 61 00 73 00 64 00}  //weight: 1, accuracy: Low
        $x_1_2 = "#newtmp#$$$.exe$$$" wide //weight: 1
        $x_1_3 = "fsfsdfsdfsdfsdf" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_QA_2147741595_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.QA!MTB"
        threat_id = "2147741595"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {16 0a 2b 20 7e ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? 5d 91 10 01 02 06 02 06 91 03 61 28 ?? ?? ?? ?? 9c 06 17 58 0a 06 02 8e 69 32 da 02 2a}  //weight: 1, accuracy: Low
        $x_1_2 = {13 30 02 00 4b 00 00 00 01 00 00 11 28 ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? 0a 0a 28 ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? 04 8e 69 80 ?? ?? ?? ?? 06 20 b0 00 00 00 28 ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? 06 2a}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_A_2147742445_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.A!ibt"
        threat_id = "2147742445"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "ibt: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {0b 16 0c 28 ?? ?? ?? ?? 02 07 69 9a 6f ?? ?? ?? ?? 74 ?? ?? ?? ?? 0d 09 16 06 08 09 8e 69 17 59 28 ?? ?? ?? ?? 08 09 8e 69 17 59 58 0c 07 23 00 00 00 00 00 00 f0 3f 58 0b 07 02 8e 69 6c 32 ?? 06 2a}  //weight: 1, accuracy: Low
        $x_1_2 = {06 07 06 07 91 1f ?? 61 d2 9c 07 17 58 0b 07 06 8e 69 32}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_B_2147742640_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.B!ibt"
        threat_id = "2147742640"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "ibt: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {2b 0e 06 07 06 07 91 1f ?? 61 d2 9c 07 17 58 0b 07 06 8e 69 32 ec}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_RB_2147748680_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.RB!MSR"
        threat_id = "2147748680"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MSR: Microsoft Security Response"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {02 1f 10 07 16 07 8e b7 28 ?? ?? ?? 0a 16 07 8e b7 17 da 0d 0c 2b 11 07 08 07 08 91 02 08 1f 10 5d 91 61 9c 08 17 d6 0c 08 09 31 eb 07 2a}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_RC_2147751353_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.RC!MSR"
        threat_id = "2147751353"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MSR: Microsoft Security Response"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "C:\\Users\\Jamie\\Documents\\Visual Studio 2008\\Projects\\WindowsApplication15\\WindowsApplication15\\obj\\Release\\WindowsApplication15.pdb" ascii //weight: 5
        $x_5_2 = "WriteProcessMemory" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_M_2147767568_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.M!MTB"
        threat_id = "2147767568"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "24"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Sof.tware\\Micr.osoft\\Win.dows\\Curr.entVer.sion\\.R.u.n\\" wide //weight: 1
        $x_1_2 = "%US.ERP.ROF.ILE.%\\A.ppD.ata.\\Ro.am.in.g\\.Mi.cr.os.of.t\\.Wind.ows\\.Star.t. Me.nu\\P.rog.rams\\" wide //weight: 1
        $x_1_3 = "S.of.tw.ar.e\\.Mi.cr.os.of.t.\\.W.i.ndow.s\\Cur.rentV.ersio.n\\Exp.lorer.\\User. She.ll .Fold.e.rs" wide //weight: 1
        $x_5_4 = "Select * from Win32_ComputerSystem" wide //weight: 5
        $x_5_5 = "SbieDll.dll" wide //weight: 5
        $x_5_6 = "AvastUI" wide //weight: 5
        $x_5_7 = "Am.si.Sc.an.Bu.ff.er" wide //weight: 5
        $x_1_8 = "CreateObject(\"WScript.Shell\").Run" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_K_2147768917_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.K!MTB"
        threat_id = "2147768917"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {02 11 17 11 08 11 09 11 19 28 26 00 00 06 12 0a 7b 25 00 00 04 11 18 11 17 11 17 8e 69 12 1a 28 06 00 00 06}  //weight: 20, accuracy: High
        $x_10_2 = {09 11 04 16 11 05 6f 0a 00 00 0a 08 11 04 16 11 04 8e 69 6f 0b 00 00 0a 25 13 05 16 3d df ff ff ff}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_MK_2147771659_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.MK!MTB"
        threat_id = "2147771659"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {12 1b 12 1c 6f ?? 00 00 06 13 1d 11 1d 2c 13 12 1c 7b ?? 00 00 04 7e ?? 00 00 0a 28 ?? 00 00 0a 2c 01 2a 7e ?? 00 00 04 12 1c 7b ?? 00 00 04 7e ?? 00 00 0a 03 8e 69}  //weight: 20, accuracy: Low
        $x_15_2 = {69 12 1f 6f ?? 00 00 06 2c 0e 11 1f 7e ?? 00 00 0a 28 ?? 00 00 0a 2c 08 11 1c 28 ?? 00 00 06 2a 7e ?? 00 00 04 12 1c 7b ?? 00 00 04 7e ?? 00 00 0a 16 11 1e 7e ?? 00 00 0a 16 12 20 6f ?? 00 00 06 13 21 11 21}  //weight: 15, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_MK_2147771659_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.MK!MTB"
        threat_id = "2147771659"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_15_1 = "InjectInMemory" ascii //weight: 15
        $x_10_2 = "-WindowStyle Hidden -Command \"Add-MpPreference -ExclusionPath '%TEMP%' -ErrorAction SilentlyContinue\"" ascii //weight: 10
        $x_5_3 = "AddDefenderExclusions" ascii //weight: 5
        $x_3_4 = "ResumeThread" ascii //weight: 3
        $x_2_5 = "Inject" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_MK_2147771659_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.MK!MTB"
        threat_id = "2147771659"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "18"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "ResumeThread_API" ascii //weight: 1
        $x_1_2 = "NtUnmapViewOfSection_API" ascii //weight: 1
        $x_1_3 = "CreateProcess_API" ascii //weight: 1
        $x_1_4 = "Wow64GetThreadContext_API" ascii //weight: 1
        $x_1_5 = "Wow64SetThreadContext_API" ascii //weight: 1
        $x_1_6 = "VirtualAllocEx_API" ascii //weight: 1
        $x_1_7 = "ReadProcessMemory_API" ascii //weight: 1
        $x_1_8 = "WriteProcessMemory_API" ascii //weight: 1
        $x_1_9 = "STARTUP_INFORMATION" ascii //weight: 1
        $x_1_10 = "PROCESS_INFORMATION" ascii //weight: 1
        $x_1_11 = "DebuggerBrowsableState" ascii //weight: 1
        $x_1_12 = "HideModuleNameAttribute" ascii //weight: 1
        $x_1_13 = "ObfuscatedByGoliath" ascii //weight: 1
        $x_1_14 = "NineRays.Obfuscator.Evaluation" ascii //weight: 1
        $x_1_15 = "get_WebServices" ascii //weight: 1
        $x_1_16 = "get_Settings" ascii //weight: 1
        $x_1_17 = "get_Controls" ascii //weight: 1
        $x_1_18 = "get_Assembly" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_C_2147772001_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.C!MTB"
        threat_id = "2147772001"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {28 0b 00 00 06 26 12 03 28 10 00 00 0a 28 13 00 00 0a 13 0b 12 02 7b 22 00 00 04 11 0a 1f 10 6a 58 73 14 00 00 0a 11 0b 11 0b 8e 69 73 15 00 00 0a 12 0c 28 0c 00 00 06 26}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_CH_2147775594_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.CH!MTB"
        threat_id = "2147775594"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "25"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "RunPe" ascii //weight: 1
        $x_1_2 = "ProcessInformation" ascii //weight: 1
        $x_1_3 = "StartupInformation" ascii //weight: 1
        $x_1_4 = "<Module>" ascii //weight: 1
        $x_1_5 = "<PrivateImplementationDetails>" ascii //weight: 1
        $x_1_6 = "GetExecutingAssembly" ascii //weight: 1
        $x_1_7 = "IntPtr" ascii //weight: 1
        $x_1_8 = "UInt32" ascii //weight: 1
        $x_1_9 = "CreateProcess" ascii //weight: 1
        $x_1_10 = "GetThreadContext" ascii //weight: 1
        $x_1_11 = "Wow64GetThreadContext" ascii //weight: 1
        $x_1_12 = "SetThreadContext" ascii //weight: 1
        $x_1_13 = "Wow64SetThreadContext" ascii //weight: 1
        $x_1_14 = "ReadProcessMemory" ascii //weight: 1
        $x_1_15 = "WriteProcessMemory" ascii //weight: 1
        $x_1_16 = "NtUnmapViewOfSection" ascii //weight: 1
        $x_1_17 = "VirtualAllocEx" ascii //weight: 1
        $x_1_18 = "ResumeThread" ascii //weight: 1
        $x_1_19 = "ToInt32" ascii //weight: 1
        $x_1_20 = "ToInt16" ascii //weight: 1
        $x_1_21 = "GetBytes" ascii //weight: 1
        $x_1_22 = "Buffer" ascii //weight: 1
        $x_1_23 = "BlockCopy" ascii //weight: 1
        $x_1_24 = "Process" ascii //weight: 1
        $x_1_25 = "GetProcessById" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_UUI_2147787055_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.UUI!MTB"
        threat_id = "2147787055"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "<VAtoFileMapping>b__20_0" ascii //weight: 1
        $x_1_2 = "<RVAtoFileMapping>b__22_0" ascii //weight: 1
        $x_1_3 = "KeyValuePair" ascii //weight: 1
        $x_1_4 = "get_IsEXE" ascii //weight: 1
        $x_1_5 = "LoadConfig" ascii //weight: 1
        $x_1_6 = "ExecuteShellcodeInTargetProcess" ascii //weight: 1
        $x_1_7 = "OpenTargetProcess" ascii //weight: 1
        $x_1_8 = "InjectAssembly" ascii //weight: 1
        $x_1_9 = "Local injection" ascii //weight: 1
        $x_1_10 = "$2e3d8c82-eb96-4e17-9b03-fe13324e81b6" ascii //weight: 1
        $x_1_11 = "LoadAssembly" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_QWER_2147799511_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.QWER!MTB"
        threat_id = "2147799511"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "JitHelpers.Ms3dLoader" ascii //weight: 1
        $x_1_2 = "ResumeLayout" ascii //weight: 1
        $x_1_3 = "MutexCreator" ascii //weight: 1
        $x_1_4 = "DebuggerNonUserCodeAttribute" ascii //weight: 1
        $x_1_5 = "Your file was successfully converted" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_TSHP_2147807533_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.TSHP!MTB"
        threat_id = "2147807533"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {02 73 17 00 00 0a 16 73 12 00 00 0a 0a 20 00 10 00 00 8d 1a 00 00 01 0b 73 11 00 00 0a 0c 16 0d 06 07 16 20 00 10 00 00 6f ?? ?? ?? 0a 0d 09 16 31 09 08 07 16 09 6f ?? ?? ?? 0a 09 16 30 e1}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_JAKS_2147807534_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.JAKS!MTB"
        threat_id = "2147807534"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {0b 06 2c 45 06 8e 2c 41 06 73 1c 00 00 0a 0c 08 16 73 1d 00 00 0a 0d 09 73 1e 00 00 0a 13 04 11 04 6f ?? ?? ?? 0a 0b de 20 11 04 2c 07 11 04 6f ?? ?? ?? 0a dc 09 2c 06 09 6f ?? ?? ?? 0a dc 08 2c 06 08 6f ?? ?? ?? 0a dc 07 2a}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_MDNT_2147807535_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.MDNT!MTB"
        threat_id = "2147807535"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {7e 2b 00 00 0a 0a 28 ?? ?? ?? 0a 00 00 00 00 00 7e 02 00 00 04 6f ?? ?? ?? 0a 0a 02 06 1f 2d 28 ?? ?? ?? 06 0b 07 16 9a 0c 02 08 07 17 9a 28 ?? ?? ?? 06 0d 02 09 1f 20 28 ?? ?? ?? 06 13 04 73 34 00 00 0a 13 05 00 11 04 13 06 16 13 07 2b 41 11 06 11 07 9a 13 08 00 02 11 08 28 ?? ?? ?? 06 17 fe 04 16 fe 01 13 09 11 09 2c 1e 00 11 08 28 ?? ?? ?? 0a 13 0a 11 0a 28 ?? ?? ?? 0a 13 0b 11 05 11 0b 6f ?? ?? ?? 0a 00 00 00 11 07 17 58 13 07 11 07 11 06 8e 69 32 b7}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_JAYS_2147807536_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.JAYS!MTB"
        threat_id = "2147807536"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "18"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "njnkjpknjRSETrdtifyUFyufytuYTify" ascii //weight: 2
        $x_1_2 = "CreateDecryptor" ascii //weight: 1
        $x_1_3 = "CryptDeriveKey" ascii //weight: 1
        $x_2_4 = "OKPIJNBIUYGHVFCTYRFDErdtyrt" ascii //weight: 2
        $x_1_5 = "BlockCopy" ascii //weight: 1
        $x_1_6 = "GetBytes" ascii //weight: 1
        $x_2_7 = {00 62 79 74 65 73 00}  //weight: 2, accuracy: High
        $x_2_8 = {00 73 75 72 72 6f 67 61 74 65 50 72 6f 63 65 73 73 00}  //weight: 2, accuracy: High
        $x_1_9 = {00 76 61 6c 75 65 00}  //weight: 1, accuracy: High
        $x_1_10 = {00 6b 65 79 00}  //weight: 1, accuracy: High
        $x_1_11 = "antiSandie" ascii //weight: 1
        $x_1_12 = "TheDec" ascii //weight: 1
        $x_1_13 = "MarshalAs" ascii //weight: 1
        $x_1_14 = "ToString" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_HMC_2147808414_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.HMC!MTB"
        threat_id = "2147808414"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "ioooooooooooooooooooooooo" ascii //weight: 1
        $x_1_2 = "CreateDecryptor" ascii //weight: 1
        $x_1_3 = "UIuiiuyorethuiytweuhiwtgeuhiwgre" ascii //weight: 1
        $x_1_4 = "ATSWriteNCPY" ascii //weight: 1
        $x_1_5 = "IIUUYIRDRDIUUI" ascii //weight: 1
        $x_1_6 = "Iytuuyrfeuioygrfeiuohygrfeuhioegruih" ascii //weight: 1
        $x_1_7 = "XORDecrypt" ascii //weight: 1
        $x_1_8 = "ToString" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_NPMP_2147808636_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.NPMP!MTB"
        threat_id = "2147808636"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {5a 19 5a 8d 21 00 00 01 0a 16 0b 02 6f ?? ?? ?? 0a 17 59 0d 2b 5a 00 16 13 04 2b 3f 00 02 11 04 09 6f ?? ?? ?? 0a 13 05 06 07 19 5a 18 58 12 05 28 ?? ?? ?? 0a 9c 06 07 19 5a 17 58 12 05 28 ?? ?? ?? 0a 9c 06 07 19 5a 12 05 28 ?? ?? ?? 0a 9c 07 17 58 0b 00 11 04 17 58 13 04 11 04 02 6f ?? ?? ?? 0a fe 04 13 06 11 06 2d b1 00 09 17 59 0d 09 16 fe 04 16 fe 01 13 07 11 07 2d 99 06 16 28 ?? ?? ?? 0a 8d 21 00 00 01 0c 06 1a 08 16 08 8e 69 28 ?? ?? ?? 0a 00 08 13 08 2b 00 11 08 2a}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_TNAP_2147809341_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.TNAP!MTB"
        threat_id = "2147809341"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {02 73 27 00 00 0a 0a 06 16 73 28 00 00 0a 0b 73 29 00 00 0a 0c 20 00 04 00 00 8d 32 00 00 01 0d 2b 2a 00 07 09 16 09 8e 69 6f ?? ?? ?? 0a 13 04 11 04 16 fe 02 16 fe 01 13 05 11 05 2c 02 2b 11 08 09 16 11 04 6f ?? ?? ?? 0a 00 00 17 13 06 2b d1 07 6f ?? ?? ?? 0a 00 08 6f ?? ?? ?? 0a 13 07 2b 00 11 07 2a}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_SO_2147809860_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.SO!MTB"
        threat_id = "2147809860"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {06 07 02 07 91 03 07 03 8e 69 5d 91 61 d2 9c 07 17 58 0b 07 02 8e 69 32 e7}  //weight: 1, accuracy: High
        $x_1_2 = "DinvokeProcessHollow2" ascii //weight: 1
        $x_1_3 = "VirusInfected" ascii //weight: 1
        $x_1_4 = "CanLoadFromDisk" ascii //weight: 1
        $x_1_5 = "LoadModuleFromDisk" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_RPZ_2147811599_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.RPZ!MTB"
        threat_id = "2147811599"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "svchost.exe" wide //weight: 1
        $x_1_2 = "ProcessHollowing" ascii //weight: 1
        $x_1_3 = "ConsoleApp1" wide //weight: 1
        $x_1_4 = "A86DDBE07E163A9F92CC4FA8470F9C979EC8AC47" ascii //weight: 1
        $x_1_5 = "CREATE_SUSPENDED" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (4 of ($x*))
}

rule Trojan_MSIL_Injector_RPU_2147812916_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.RPU!MTB"
        threat_id = "2147812916"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "3.120.153.105" wide //weight: 1
        $x_1_2 = "Server.txt" wide //weight: 1
        $x_1_3 = "Invoke" wide //weight: 1
        $x_1_4 = "EntryPoint" wide //weight: 1
        $x_1_5 = "1A0571712A2F303411151A162C0A02322A2F2B7F" wide //weight: 1
        $x_1_6 = "WebClient" ascii //weight: 1
        $x_1_7 = "FromBase64String" ascii //weight: 1
        $x_1_8 = "LateGet" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_RPU_2147812916_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.RPU!MTB"
        threat_id = "2147812916"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "cdn.discordapp.com" wide //weight: 1
        $x_1_2 = "OctoSniff_Install.log" wide //weight: 1
        $x_1_3 = "Reflection.Assembly" wide //weight: 1
        $x_1_4 = "GetByteArrayAsync" wide //weight: 1
        $x_1_5 = "Nkcjdzelzsmvtvgdchkpqwpw" wide //weight: 1
        $x_1_6 = "Sleep" wide //weight: 1
        $x_1_7 = "HttpClient" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_NE_2147822943_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.NE!MTB"
        threat_id = "2147822943"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {04 03 61 1f 10 59 06 7e 29 00 00 04 20 8a 00 00 00 7e 29 00 00 04 20 8a 00 00 00 91 7e 13 00 00 04 1f 5e 93 61 1f 3a 5f 9c 61 45 01 00 00 00 0d 00 00 00}  //weight: 1, accuracy: High
        $x_1_2 = {91 7e 11 00 00 04 06 91 7e 16 00 00 04 1f 1f 5f 62 06 61 7e 17 00 00 04 58 61 d2 9c 1c 0c 2b 98}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_NEC_2147831359_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.NEC!MTB"
        threat_id = "2147831359"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "21"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "$4516E0E1-5C0E-4B4E-9A32-9E37E23E7426" ascii //weight: 5
        $x_5_2 = "YippHB.dll" ascii //weight: 5
        $x_4_3 = "8.87.0.406" wide //weight: 4
        $x_3_4 = "PPsxtqiU" ascii //weight: 3
        $x_3_5 = "PolwKb" ascii //weight: 3
        $x_1_6 = "WriteProcessMemory" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_NI_2147837018_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.NI!MTB"
        threat_id = "2147837018"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {28 6b 00 00 0a 02 6f ?? ?? ?? 0a 28 ?? ?? ?? 0a 0a 73 ?? ?? ?? 0a 25 20 ?? ?? ?? 7d 28 ?? ?? ?? 06 6f ?? ?? ?? 0a 25 20 ?? ?? ?? 7d 28 ?? ?? ?? 06 06 28 ?? ?? ?? 0a 6f ?? ?? ?? 0a 25 17 6f ?? ?? ?? 0a 25 17 6f ?? ?? ?? 0a 25 17 6f ?? ?? ?? 0a 28 ?? ?? ?? 0a}  //weight: 5, accuracy: Low
        $x_5_2 = {03 1f 10 28 0b 00 00 2b 28 ?? ?? ?? 2b 0b 03 1f 10 28 ?? ?? ?? 2b 03 8e 69 1f 10 59 28 ?? ?? ?? 2b 28 ?? ?? ?? 2b 0c 06 02 7b ?? ?? ?? 04 6f ?? ?? ?? 0a 06 07 6f ?? ?? ?? 0a 06 17 6f ?? ?? ?? 0a 06 18 6f ?? ?? ?? 0a 06 06 6f ?? ?? ?? 0a 06 6f ?? ?? ?? 0a 6f ?? ?? ?? 0a 0d}  //weight: 5, accuracy: Low
        $x_1_3 = "Fartsyphhqtwblw" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_NBL_2147896411_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.NBL!MTB"
        threat_id = "2147896411"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {17 58 20 ff 00 00 00 5f 0c 09 11 07 08 91 58 20 ff 00 00 00 5f 0d 11 07 08 91 13 09 11 07 08 11 07 09 91 9c 11 07 09 11 09 9c 11 06 11 04 11 07 11 07 08 91 11 07 09 91 58 20 ff 00 00 00 5f 91 06 11 04 91 61 9c 11 04 17 58 13 04 11 04 11 0c 31 ad 11 06 2a}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_NL_2147898971_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.NL!MTB"
        threat_id = "2147898971"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_4_1 = "ayendonjeans.com/Zvejhoosrg.vdf" ascii //weight: 4
        $x_1_2 = "DynamicInvoke" ascii //weight: 1
        $x_1_3 = "Invoke" ascii //weight: 1
        $x_1_4 = "HtmlDecode" ascii //weight: 1
        $x_1_5 = "InvokeCode" ascii //weight: 1
        $x_1_6 = "DebuggerHiddenAttribute" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_N_2147898977_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.N!MTB"
        threat_id = "2147898977"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {20 6b 64 db 7d 20 2d c7 79 78 61 20 68 35 cf 69 58 61 58 61 ?? ?? ?? ?? ?? 61 61 61 5f 62 0a 02}  //weight: 3, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_ABK_2147899447_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.ABK!MTB"
        threat_id = "2147899447"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {0e 04 0b 07 17 2e 08 2b 00 07 18 2e 0b 2b 2f 00 02 03 5d 0c 08 0a 2b 2b 00 04 05 28 ?? ?? ?? ?? 28 ?? ?? ?? ?? 04 28 ?? ?? ?? ?? 05 28 ?? ?? ?? ?? 28 ?? ?? ?? ?? 28 ?? ?? ?? ?? 0a 2b 05 00 16 0a 2b 00 06 2a}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_NN_2147901672_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.NN!MTB"
        threat_id = "2147901672"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "16"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "Crypter\\AdelTutorials" ascii //weight: 5
        $x_5_2 = "Crypter\\server1" ascii //weight: 5
        $x_1_3 = "encrypted" ascii //weight: 1
        $x_1_4 = "GeneratePassword" ascii //weight: 1
        $x_1_5 = "CreateDecryptor" ascii //weight: 1
        $x_1_6 = "AES_Decrypt" ascii //weight: 1
        $x_1_7 = "NtReadVirtualMemory" ascii //weight: 1
        $x_1_8 = "NtUnmapViewOfSection" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_NITA_2147921880_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.NITA!MTB"
        threat_id = "2147921880"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {16 0c 2b 01 00 02 74 ?? 00 00 01 08 20 00 04 00 00 d6 17 da 17 d6 8d ?? 00 00 01 28 ?? ?? 00 0a 74 ?? 00 00 1b 10 00 07 02 08 20 00 04 00 00 6f ?? ?? 00 0a 0d 08 09 d6 0c 09 20 00 04 00 00}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_NITA_2147921880_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.NITA!MTB"
        threat_id = "2147921880"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {03 04 1f 0c 58 28 ?? 00 00 0a 0c 03 04 1f 10 58 28 ?? 00 00 0a 0d 03 04 1f 14 58 28 ?? 00 00 0a 13 04 09 2c 3e 09 8d 2f 00 00 01 13 05 03 11 04 11 05 16 11 05 8e 69 28 ?? 00 00 0a 7e 08 00 00 04 7e 02 00 00 04 7b 0a 00 00 04 02 08 58 11 05 11 05 8e 69 0f 03 6f ?? 00 00 06 2d 06 73 2e 00 00 0a 7a 04 1f 28 58 10 02 07 17 58 0b 07 06 32 8f}  //weight: 2, accuracy: Low
        $x_1_2 = "LogEncryptionResult" ascii //weight: 1
        $x_1_3 = "shellcode" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_G_2147924873_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.G!MTB"
        threat_id = "2147924873"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {7b 24 00 00 04 11 ?? 7b 25 00 00 04 20 00 04 00 00 6a 58 28 0f 00 00 0a 11 ?? 11 ?? 8e 69 28 10 00 00 0a 12 ?? 28 04 00 00 06}  //weight: 10, accuracy: Low
        $x_1_2 = "injector-side VirtualProtectEx ok=" wide //weight: 1
        $x_1_3 = "shellcode lastErr=" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_SWC_2147925563_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.SWC!MTB"
        threat_id = "2147925563"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {02 7b 04 00 00 04 03 02 7b 04 00 00 04 03 91 20 45 01 00 00 61 d2 9c 2a}  //weight: 2, accuracy: High
        $x_2_2 = {02 7e 14 00 00 0a 7d 01 00 00 04 02 28 ?? 00 00 0a 20 fc 05 00 00 28 ?? 00 00 0a 02 28 ?? 00 00 06 20 3c 15 00 00 28 ?? 00 00 0a 02 7b 03 00 00 04 72 01 00 00 70 6f ?? 00 00 0a 14 16 8d 1b 00 00 01 6f ?? 00 00 0a 26 2a}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_NIT_2147926331_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.NIT!MTB"
        threat_id = "2147926331"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {00 72 1d 00 00 70 28 ?? 00 00 0a 72 31 00 00 70 72 45 00 00 70 28 ?? 00 00 06 00 02 28 ?? 00 00 0a 72 5b 00 00 70 28 ?? 00 00 0a 28 ?? 00 00 0a 72 73 00 00 70 28 ?? 00 00 0a 28 ?? 00 00 06 00 28 ?? 00 00 0a 72 5b 00 00 70 28 ?? 00 00 0a 28 ?? 00 00 0a 00 28 ?? 00 00 0a 72 73 00 00 70 28 ?? 00 00 0a 28 ?? 00 00 0a 26 15 28 ?? 00 00 0a 00 2a}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_NIT_2147926331_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.NIT!MTB"
        threat_id = "2147926331"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {07 11 04 06 11 04 91 03 11 04 03 8e b7 5d 91 11 04 08 d6 03 8e b7 d6 1d 5f 62 d2 20 00 01 00 00 5d 61 b4 9c 11 04 17 d6 13 04 11 04 11 05 31 d0}  //weight: 2, accuracy: High
        $x_2_2 = {02 08 11 04 6f ?? 00 00 0a 0d 09 16 16 16 16 28 ?? 00 00 0a 28 ?? 00 00 0a 2c 27 06 12 03 28 ?? 00 00 0a 6f ?? 00 00 0a 06 12 03 28 ?? 00 00 0a 6f ?? 00 00 0a 06 12 03 28 ?? 00 00 0a 6f ?? 00 00 0a 11 04 17 d6 13 04 11 04 11 06 31 b2}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_SWD_2147928352_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.SWD!MTB"
        threat_id = "2147928352"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {11 0d 11 09 28 ?? 00 00 06 26 11 06 28 ?? 00 00 0a 13 0e 11 09 20 88 00 00 00 28 ?? 00 00 0a 13 0f 11 0c 11 0f 1f 10 6a 58 11 0e 1e 16 6a 28 ?? 00 00 06 26 11 09 20 80 00 00 00 11 06 09 6a 58 28 ?? 00 00 0a 00 11 0d 11 09 28 ?? 00 00 06 26 11 0d 28 ?? 00 00 06 26}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_MBWJ_2147929493_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.MBWJ!MTB"
        threat_id = "2147929493"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "Pimycuhynaxaefanaetawae" ascii //weight: 2
        $x_1_2 = "Wyqijumylyshefishaepyky" ascii //weight: 1
        $x_1_3 = "eaf89bed.Resources" ascii //weight: 1
        $x_1_4 = "d5e9d5d0a34d" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_AYA_2147930964_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.AYA!MTB"
        threat_id = "2147930964"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {08 11 09 08 28 0d 00 00 06 5d 08 11 09 08 28 0d 00 00 06 5d 91 07 11 09 07 28 0d 00 00 06 5d 91 61 08 11 09 17 d6 08 28 0d 00 00 06 5d 91 da 20 00 01 00 00 d6 20 00 01 00 00 5d b4 9c 11 09 17 d6 13 09 11 09 11 08 31 b7}  //weight: 2, accuracy: High
        $x_1_2 = "HXX.Form1.resources" ascii //weight: 1
        $x_1_3 = "GetPixel" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_AYA_2147930964_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.AYA!MTB"
        threat_id = "2147930964"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_8_1 = {06 07 28 05 00 00 06 0c 7e 0b 00 00 0a 08 8e 69 20 00 30 00 00 1f 40 28 01 00 00 06 0d 09 7e 0b 00 00 0a 28 0c 00 00 0a 16 fe 01 13 05 11 05 2d 30 00 08 16 09 08 8e 69 28 0d 00 00 0a 00 7e 0b 00 00 0a 16 09 7e 0b 00 00 0a 16 7e 0b 00 00 0a 28 02 00 00 06 13 04 11 04 15 28 03 00 00 06 26}  //weight: 8, accuracy: High
        $x_1_2 = "ZeroDayInjector" ascii //weight: 1
        $x_1_3 = "InjectAndRun" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_CDC_2147934833_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.CDC!MTB"
        threat_id = "2147934833"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_4_1 = {00 06 02 09 6f 1b 01 00 0a 03 09 6f 1b 01 00 0a 61 60 0a 00 09 17 58 0d 09 02 6f a6 00 00 0a fe 04 13 04 11 04 2d d9}  //weight: 4, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_CDB_2147935601_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.CDB!MTB"
        threat_id = "2147935601"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_4_1 = {6a 5f 69 95 61 d2 9c 00 11 06 17 58 13 06 11 06 11 09 13 0b 11 0b 31 a3}  //weight: 4, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_SWE_2147935625_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.SWE!MTB"
        threat_id = "2147935625"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {17 0a 06 17 58 0a 06 1f 0f 31 f7 28 ?? 00 00 0a 72 b7 00 00 70 28 ?? 00 00 06 74 01 00 00 1b 28 ?? 00 00 06 6f ?? 00 00 0a 28 ?? 00 00 06 20 e8 03 00 00 28 ?? 00 00 0a 2b f4}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_SWF_2147935630_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.SWF!MTB"
        threat_id = "2147935630"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {2b 02 26 16 2b 02 26 16 20 38 02 00 00 8d 01 00 00 01 25 d0 01 00 00 04 28 02 00 00 06 80 02 00 00 04 20 8a 00 00 00 8d 02 00 00 01 25 d0 03 00 00 04 28 02 00 00 06 80 04 00 00 04 2a}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_EARW_2147936230_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.EARW!MTB"
        threat_id = "2147936230"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {08 09 06 11 04 9a 6f 61 00 00 0a 25 26 a2 11 04 17 58 13 04 09 17 58 0d 11 04 06 8e 69 32 e1}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_EAPQ_2147936729_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.EAPQ!MTB"
        threat_id = "2147936729"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {03 11 0c 16 11 0a 6f 44 00 00 0a 26 11 09 11 0c 16 11 0a 11 0b 16 6f 4f 00 00 0a 13 0e 7e 0a 00 00 04 11 0b 16 11 0e 6f 50 00 00 0a 11 0d 11 0a 58 13 0d 11 0d 11 0a 58 6a 03 6f 48 00 00 0a 32 bf}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_AMTB_2147946203_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector!AMTB"
        threat_id = "2147946203"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "BLACKHAWK.dll" ascii //weight: 2
        $x_2_2 = "BLACKHAWK.pdb" ascii //weight: 2
        $x_2_3 = "BLACKHAWK.Properties" ascii //weight: 2
        $n_100_4 = "Uninst.exe" ascii //weight: -100
        $n_100_5 = "Uninstaller.exe" ascii //weight: -100
        $n_100_6 = "Uninstal.exe" ascii //weight: -100
    condition:
        (filesize < 20MB) and
        (not (any of ($n*))) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_AHB_2147947693_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.AHB!MTB"
        threat_id = "2147947693"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "40"
        strings_accuracy = "High"
    strings:
        $x_30_1 = {11 07 11 08 11 05 11 08 91 11 06 11 08 11 06 8e 69 5d 91 61 d2 9c 11 08 17 58 13 08 11 08 11 05 8e 69 3f d9 ff ff ff}  //weight: 30, accuracy: High
        $x_30_2 = {08 09 06 09 91 07 09 07 8e 69 5d 91 61 d2 9c 09 17 58 0d 09 06 8e 69 3f e4 ff ff ff}  //weight: 30, accuracy: High
        $x_10_3 = {28 05 00 00 0a 13 06 11 05 8e 69 8d 06 00 00 01 13 07 16 13 08}  //weight: 10, accuracy: High
        $x_10_4 = {28 01 00 00 0a 0b 06 8e 69 8d 01 00 00 01 0c 16 0d 38 13 00 00 00}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_30_*) and 1 of ($x_10_*))) or
            ((2 of ($x_30_*))) or
            (all of ($x*))
        )
}

rule Trojan_MSIL_Injector_AKQ_2147948431_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.AKQ!MTB"
        threat_id = "2147948431"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_3_1 = {11 05 28 2c 00 00 0a 13 08 11 06 28 2c 00 00 0a 13 09 11 07 11 08 11 09 28 12 00 00 06 13 0a 11 0a 28 2c 00 00 0a 13 0b 11 04 39 0f 00 00 00 72 65 02 00 70 80 01 00 00 04 38 0a 00 00 00 72 a5 02 00 70 80 01 00 00 04 73 01 00 00 06 13 0c 11 0c 7e 01 00 00 04 11 0b 6f 11 00 00 06 2a}  //weight: 3, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_CSI_2147953335_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.CSI!MTB"
        threat_id = "2147953335"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {28 23 00 00 06 28 6e 00 00 0a 28 6f 00 00 0a 73 25 00 00 0a 0a 7e 04 00 00 04 28 1e 00 00 0a 06 72 a1 0e 00 70 28 01 00 00 06 6f 70 00 00 0a 74 01 00 00 1b 6f 71 00 00 0a 28 11 00 00 0a 28 0d 00 00 06 0b 28 3e 00 00 0a 72 8f 16 00 70 28 01 00 00 06 28 3c 00 00 0a 0c 08 07 28 72 00 00 0a 08 28 3d 00 00 0a 2c 1e 73 60 00 00 0a 25 08 73 73 00 00 0a 25 17 6f 62 00 00 0a 6f 74 00 00 0a 6f 66 00 00 0a 26}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_TWK_2147954661_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.TWK!MTB"
        threat_id = "2147954661"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {07 72 83 00 00 70 28 26 00 00 06 28 16 00 00 06 28 15 00 00 06 6f 24 00 00 0a 07 72 95 00 00 70 28 27 00 00 06 28 16 00 00 06 28 15 00 00 06 6f 24 00 00 0a de 0a 07 2c 06 07 6f 25 00 00 0a dc 28 28 00 00 06 28 16 00 00 06 28 15 00 00 06 0a 28 0e 00 00 06 06 28 02 00 00 06 26 2a}  //weight: 2, accuracy: High
        $x_2_2 = {73 33 00 00 0a 25 06 6f 34 00 00 0a 25 72 4b 01 00 70 6f 35 00 00 0a 25 72 7d 01 00 70 6f 36 00 00 0a 25 17 6f 37 00 00 0a 25 17 6f 38 00 00 0a 0b 07 28 39 00 00 0a 20 f4 01 00 00 28 3a 00 00 0a 25 6f 3b 00 00 0a 2c 0b 72 89 01 00 70 73 3c 00 00 0a 7a 6f 3d 00 00 0a 0c de 17}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_KK_2147957571_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.KK!MTB"
        threat_id = "2147957571"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {06 11 07 07 5d 91 61 d2 9c 11 07 17 58 13 07 11 0b 17 58 13 0b 11 0b 09 19 5a 32 d2}  //weight: 20, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_KK_2147957571_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.KK!MTB"
        threat_id = "2147957571"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {11 05 11 08 11 09 58 11 06 11 09 91 11 07 11 09 91 61 d2 9c 11 09 17 58 13 09 11 09 1f 10 32 e0}  //weight: 20, accuracy: High
        $x_10_2 = {06 16 95 06 17 95 61 06 18 95 61 02 07 19 58 95 61}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_KK_2147957571_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.KK!MTB"
        threat_id = "2147957571"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {09 11 05 8f 15 00 00 01 25 71 15 00 00 01 11 04 11 05 11 04 8e 69 5d 91 61 d2 81 15 00 00 01 11 05 17 58 13 05 11 05 09 8e 69 32 d4}  //weight: 20, accuracy: High
        $x_10_2 = "HAL9TH" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_RR_2147962417_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.RR!MTB"
        threat_id = "2147962417"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {6f 2b 00 00 0a 2c 07 07 0a 17 2b d9 de 3e 07 28 37 00 00 0a 28 49 00 00 0a 6f 2c 00 00 0a de 0e}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_RR_2147962417_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.RR!MTB"
        threat_id = "2147962417"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {11 1d 8d 52 00 00 01 13 1f 7e e3 00 00 04 02 11 1e 11 1f 16 11 1d 28 [0-5] 00 11 10 11 0a 7b 18 00 00 04 7e e1 00 00 04 7e e4 00 00 04 11 0f 28 [0-5] 11 1c 6a 58 28 [0-5] 11 1f 11 1d 12 19 6f 42 00 00 06 26 00 11 1a 17 58 68 13 1a 11 1a 11 04 fe 04 13 21 11 21 3a}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_AH_2147963440_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.AH!MTB"
        threat_id = "2147963440"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "High"
    strings:
        $x_30_1 = "Cant Create Process..!" ascii //weight: 30
        $x_20_2 = "$f38280cb-0519-42c2-a283-4775453cabcc" ascii //weight: 20
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_AH_2147963440_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.AH!MTB"
        threat_id = "2147963440"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {11 36 1e 1f 2e 9c 11 36 1f 09 1f 64 9c 11 36 1f 0a 1f 6c 9c 11 36 1f 0b 1f 6c 9c 11 36}  //weight: 20, accuracy: High
        $x_30_2 = {11 2a 20 00 30 00 00 1a 6f ?? ?? ?? 06 13 24 11 24 16 33 06 73 ?? ?? ?? 0a 7a 11 1c 12 09 7b ?? ?? ?? 04 11 24 04 11 29 12 0c 6f ?? ?? ?? 06}  //weight: 30, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_SX_2147963885_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.SX!MTB"
        threat_id = "2147963885"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "95"
        strings_accuracy = "High"
    strings:
        $x_30_1 = "= Get-Process -Name (\"rerolpxe\"[-1..-8] -join \"\") -ErrorAction SilentlyContinue" ascii //weight: 30
        $x_20_2 = "$SHOULDERElection, $SHOULDERElection.Length," ascii //weight: 20
        $x_20_3 = "$SHOULDERElection = $combinedData" ascii //weight: 20
        $x_15_4 = "$mutex = New-Object System.Threading.Mutex($false, $mutexName)" ascii //weight: 15
        $x_8_5 = "$result = [WinAPI]::WriteProcessMemory($hProcess, $allocAddr, $SHOULDERElection, $SHOULDERElection.Length" ascii //weight: 8
        $x_2_6 = "$expProc = Get-Process -Id $O1MdVYI -ErrorAction SilentlyContinue" ascii //weight: 2
        $x_8_7 = "Re-inject into new explorer.exe process" ascii //weight: 8
        $x_2_8 = "Create remote thread to execute shellcode" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_30_*) and 2 of ($x_20_*) and 1 of ($x_15_*) and 1 of ($x_8_*) and 1 of ($x_2_*))) or
            ((1 of ($x_30_*) and 2 of ($x_20_*) and 1 of ($x_15_*) and 2 of ($x_8_*))) or
            (all of ($x*))
        )
}

rule Trojan_MSIL_Injector_KKA_2147965483_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.KKA!MTB"
        threat_id = "2147965483"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {11 07 11 0d 8f 1f 00 00 01 25 47 06 11 0d 06 8e 69 5d 91 61 d2 52 00 11 0d 17 58 13 0d 11 0d 11 07 8e 69 fe 04 13 0e 11 0e 2d d4}  //weight: 20, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_KKA_2147965483_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.KKA!MTB"
        threat_id = "2147965483"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "High"
    strings:
        $x_20_1 = "ism.puteStneilC.tcennoCneercS\\pmeT\\:C i/' exe.cexeism ssecorP-tratS ;'ism.puteStneilC.tcennoCneercS\\pmeT\\:C' o-" ascii //weight: 20
        $x_15_2 = "L- exe.lruc ;lluN-tuO | ecroF- 'pmeT\\:C' htaP- yrotceriD epyTmetI" ascii //weight: 15
        $x_10_3 = "metI-weN;8 sdnoceS- peelS-tratS;ecroF- s$ noisnetxEnoisulcxE- )erutcurtSataDetercnoC$" ascii //weight: 10
        $x_5_4 = ":wen!rotartsinimdA:noitavelE" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_ARR_2147965720_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.ARR!MTB"
        threat_id = "2147965720"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_11_1 = {06 07 6c 28 ?? ?? ?? ?? 6b 58 0a 07 17 58 0b 07}  //weight: 11, accuracy: Low
        $x_9_2 = {16 11 07 11 08 16 7e ?? 00 00 0a 28 ?? ?? ?? ?? 26 08 11 05 17}  //weight: 9, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_ARR_2147965720_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.ARR!MTB"
        threat_id = "2147965720"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_16_1 = {07 09 02 09 91 06 09 06 8e b7 5d 91 61 9c 09 17 d6 0d 09 11 04 31 e9}  //weight: 16, accuracy: High
        $x_4_2 = {0a 02 8e b7 17 da 17 d6 8d ?? ?? ?? ?? 0b 16 02 8e b7 17 da 13 04 0d 2b 12}  //weight: 4, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_ARR_2147965720_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.ARR!MTB"
        threat_id = "2147965720"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_7_1 = "$pnp = Get-PnpDevice -InstanceId (\"PCI\\\" + $pciShort + \"*\") -ErrorAction SilentlyContinue" ascii //weight: 7
        $x_3_2 = ".exe /F \"$target\" /R /D Y 2>$null" ascii //weight: 3
        $x_8_3 = "while (($vm.State -ne 'Off') -and ($waited -lt $maxWaitShutdown))" ascii //weight: 8
        $x_4_4 = "$friendlyName = if ($pnp) { $pnp.FriendlyName } else { $gpu.Name }" ascii //weight: 4
        $x_6_5 = "Write-Log (\"[$($VMName)] Copying $($Source) -> $($target) ($($FileMask))\")" ascii //weight: 6
        $x_2_6 = "Inject Drivers" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_SXA_2147966189_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.SXA!MTB"
        threat_id = "2147966189"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "40"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {12 01 7b 19 00 00 04 11 07 08 09 12 08 28 ?? 00 00 06 2d 2a 12 01 7b 19 00 00 04 17 28 ?? 00 00 06 26}  //weight: 30, accuracy: Low
        $x_10_2 = {13 04 11 04 16 72 ?? ?? 00 70 a2 11 04 17 6f ?? 00 00 0a 0a 06 8e 69 73 ?? 00 00 0a 0b 06}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_SXB_2147966287_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.SXB!MTB"
        threat_id = "2147966287"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "40"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {02 7b 3d 00 00 0a 6f ?? 00 00 0a 03 02 28 ?? 00 00 0a 6f ?? 00 00 0a 13 04 11 04 04 6f ?? 00 00 0a 0a 00 de 08}  //weight: 30, accuracy: Low
        $x_10_2 = {16 0a 02 28 ?? 00 00 0a 7e ?? 00 00 0a 28 ?? 00 00 0a 0b 07 2c 05 00 06 0c 2b 42 02 28 ?? 00 00 0a 0d 09 2c 05}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_SXC_2147966385_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.SXC!MTB"
        threat_id = "2147966385"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {02 28 13 00 00 06 0a 18 8d 07 00 00 01 13 04 11 04 16 72 ?? ?? 00 70 a2 11 04 17 72 ?? ?? 00 70 a2 11 04 0b 07}  //weight: 30, accuracy: Low
        $x_20_2 = {28 15 00 00 06 12 01 7b 13 00 00 04 08 03 03 8e 69 12 03 28 06 00 00 06 2d 2a}  //weight: 20, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_SXD_2147966923_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.SXD!MTB"
        threat_id = "2147966923"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {8e 69 12 02 6f b7 00 00 06 0a 06 [0-14] 16 13 ?? 02 7b 42 00 00 04 02}  //weight: 20, accuracy: Low
        $x_10_2 = "early bird injection" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_SXE_2147967331_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.SXE!MTB"
        threat_id = "2147967331"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {26 12 01 7b 13 00 00 04 08 03 03 8e 69 12 03 28 ?? 00 00 06 2d 2a 12 01 7b 13 00 00 04 17 28 ?? 00 00 06 26}  //weight: 30, accuracy: Low
        $x_10_2 = "InjectIntoProcess" ascii //weight: 10
        $x_10_3 = "ExecuteMemoryOperation" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_PWE_2147967723_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.PWE!MTB"
        threat_id = "2147967723"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_8_1 = {06 17 58 d2 0a 07 09 06 91 58 d2 0b 09 06 91 0c 09 06 09 07 91 9c 09 07 08 9c 02 11 05 8f ?? ?? 00 01 25 47 09 09 06 91 09 07 91 58 [0-16] 28 ?? 00 00 06 5d 91 61 d2 52 11 05 17 58 13 05 11 05 02 8e 69}  //weight: 8, accuracy: Low
        $x_1_2 = "HotPatchHookDel" ascii //weight: 1
        $x_1_3 = "XATHookEAT" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_MKA_2147967808_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.MKA!MTB"
        threat_id = "2147967808"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {28 14 00 00 06 2d 07 28 ?? 00 00 06 2c 02 2b 07 28 ?? 00 00 06 2c 02 2b 07 28 ?? 00 00 06 2c 02 2b 07 28 ?? 00 00 06 2c 06 14 28 ?? 00 00 0a}  //weight: 20, accuracy: Low
        $x_10_2 = "DetectSandboxie" ascii //weight: 10
        $x_5_3 = "RunAntiAnalysis" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_NWA_2147968602_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.NWA!MTB"
        threat_id = "2147968602"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "39f61d1e-ec4f-415c-8d02-7f6d64400e34" ascii //weight: 2
        $x_2_2 = "Self-Inject" ascii //weight: 2
        $x_1_3 = "STRAZNJICA.GRUBUTT" ascii //weight: 1
        $x_1_4 = "SELECT * FROM Win32_ComputerSystem" ascii //weight: 1
        $x_1_5 = "CheckRemoteDebuggerPresent" ascii //weight: 1
        $x_1_6 = "NtQueryVirtualMemory" ascii //weight: 1
        $x_1_7 = "GetExecutingAssembly" ascii //weight: 1
        $x_1_8 = "ToBase64String" ascii //weight: 1
        $x_1_9 = "virtualbox" ascii //weight: 1
        $x_1_10 = "ollydbg" ascii //weight: 1
        $x_1_11 = "immunity debugger" ascii //weight: 1
        $x_1_12 = "wireshark" ascii //weight: 1
        $x_1_13 = "processhacker" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_YDM_2147969181_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.YDM!MTB"
        threat_id = "2147969181"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_6_1 = {7e 0e 00 00 04 25 2d 17 26 7e 0d 00 00 04 fe 06 29 00 00 06 73 5a 00 00 0a 25 80 0e 00 00 04 03 6f 5b 00 00 0a 03 17 63 59 2a}  //weight: 6, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_AB_2147969269_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.AB!MTB"
        threat_id = "2147969269"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "[*] --- Process Hollowing x86 Started ---" ascii //weight: 1
        $x_1_2 = "[+] Payload decrypted: {0} bytes" ascii //weight: 1
        $x_1_3 = "[+] Process resumed and payload running!" ascii //weight: 1
        $x_1_4 = "notepad.exe" ascii //weight: 1
        $x_1_5 = "WriteProcessMemory" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_PAA_2147969436_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.PAA!MTB"
        threat_id = "2147969436"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_3_1 = {16 13 0b 2b 25 11 09 11 0b 11 09 11 0b 91 11 0a 11 0b 11 0a 8e 69 5d 91 61 11 0b 20 ff 00 00 00 5f 61 d2 9c 11 0b 17 58 13 0b 11 0b 11 09 8e 69 fe 04 13 0c 11 0c 2d cd}  //weight: 3, accuracy: High
        $x_3_2 = {13 0b 2b 27 00 11 09 11 0b 11 09 11 0b 91 11 0a 11 0b 11 0a 8e 69 5d 91 61 11 0b 20 ff 00 00 00 5f 61 d2 9c 00 11 0b 17 58 13 0b 11 0b 11 09 8e 69 fe 04 13 0c 11 0c 2d cb 11 09 13 07 de 0d}  //weight: 3, accuracy: High
        $x_2_3 = "K9#f2Lp!mQ9xZ7aR3tWv5yB8nE1sU4dQ" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((2 of ($x_3_*))) or
            (all of ($x*))
        )
}

rule Trojan_MSIL_Injector_MQR_2147969483_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.MQR!MTB"
        threat_id = "2147969483"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "14"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {73 0d 00 00 06 13 04 11 04 02 7e 07 00 00 0a 7e 08 00 00 0a 7e 08 00 00 0a 16 20 04 00 00 08 7e 08 00 00 0a 14 12 02 12 03 6f 0e}  //weight: 2, accuracy: High
        $x_2_2 = {fe 06 06 00 00 06 73 21 00 00 06 13 11 11 11 12 03 7b 01 00 00 04 11 06 11 0e 20 00 30 00 00 1f 40 6f 22}  //weight: 2, accuracy: High
        $x_2_3 = {fe 06 01 00 00 06 73 29 00 00 06 13 1f 11 1f 12 03 7b 02 00 00 04 6f 2a}  //weight: 2, accuracy: High
        $x_2_4 = {7a 14 fe 06 01 00 00 06 73 29 00 00 06 13 1f 11 1f 12 03 7b 02 00 00 04 6f 2a}  //weight: 2, accuracy: High
        $x_1_5 = "VirtualAllocEx" ascii //weight: 1
        $x_1_6 = "WriteProcessMemory" ascii //weight: 1
        $x_1_7 = "CreateProcessA" ascii //weight: 1
        $x_1_8 = "ZwUnmapViewOfSection" ascii //weight: 1
        $x_1_9 = "ResumeThread" ascii //weight: 1
        $x_1_10 = "TargetPath" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_SXF_2147969521_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.SXF!MTB"
        threat_id = "2147969521"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {13 19 11 18 2c ?? 11 18 8d ?? 00 00 01 13 1a 03 11 19 11 1a 16 11 1a 8e 69 28 ?? 00 00 0a 11 13 12 03}  //weight: 30, accuracy: Low
        $x_20_2 = {11 06 11 0e ?? ?? ?? ?? 00 1f 40 6f ?? 00 00 06 13 12 11 12 2d 06 73 ?? 00 00 0a 7a 14 fe ?? ?? 00 00 06}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_AQ_2147969728_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.AQ!MTB"
        threat_id = "2147969728"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {06 7b 13 01 00 04 16 20 07 00 02 00 28 49 00 00 0a 11 06 28 46 00 00 0a 28 49 00 00 0a 7e 2c 00 00 0a 7e 2c 00 00 0a 28 1c 00 00 06 26 72 91 7c 06 70 28 4b 00 00 0a 72 9f 7c 06 70 28 4c 00 00 0a 14 7e 2c 00 00 0a 7e 2c 00 00 0a 16 20 04 00 08 00 7e 2c 00 00 0a 14 12 00 12 01 28 1a 00 00 06 26 20 f4 01 00 00 28 4d 00 00 0a 28 2d 00 00 06 2a}  //weight: 2, accuracy: High
        $x_2_2 = {72 c7 7b 06 70 28 13 00 00 06 72 e1 7b 06 70 28 13 00 00 06 72 f5 7b 06 70 28 13 00 00 06 72 13 7c 06 70 28 13 00 00 06 72 2d 7c 06 70 28 13 00 00 06 72 43 7c 06 70 28 13 00 00 06 72 57 7c 06 70 28 13 00 00 06 72 6b 7c 06 70 28 13 00 00 06 12 00 fe 15 19 00 00 02 12 01 fe 15 1b 00 00 02 72 7f 7c 06 70 28 3e 00 00 0a 16 0c}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_LRH_2147970112_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.LRH!MTB"
        threat_id = "2147970112"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "41"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {02 28 14 00 00 06 0a 18 8d 0d 00 00 01 13 04 11 04 16 72 61 00 00 70 a2 11 04 17 72 a5 00 00 70 a2 11 04 0b 07 13 05 16 13 06 2b 19 11 05 11 06 9a 0c 08 06 28 16 00 00 06 2c 04 17 0d de 10 11 06 17 58 13 06 11 06 11 05 8e 69 32 df 16 2a 09 2a}  //weight: 20, accuracy: High
        $x_6_2 = "ExecuteMemoryOperation" ascii //weight: 6
        $x_1_3 = "ParameterFirst" ascii //weight: 1
        $x_2_4 = "ParameterSecond" ascii //weight: 2
        $x_3_5 = "ParametersSeventh" ascii //weight: 3
        $x_4_6 = "ParametersFirth" ascii //weight: 4
        $x_5_7 = "QueueUserAPC" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_SXG_2147970232_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.SXG!MTB"
        threat_id = "2147970232"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {7e 07 00 00 04 7e 01 00 00 04 7e 02 00 00 04 60 7e 03 00 00 04 60 16 03 6f 0a 00 00 06 0a 7e 08 00 00 04 06 7e 0f 00 00 0a 02 8e 69 7e 04 00 00 04 7e 05 00 00 04 6f 0e 00 00 06 0b 7e 09 00 00 04 06}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_SXH_2147971006_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.SXH!MTB"
        threat_id = "2147971006"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {28 2e 00 00 0a 13 09 12 00 7b ?? 00 00 04 12 12 12 07 7b ?? 00 00 04 1e d7 6e 28 25 00 00 0a 11 12 11 09 11 09 8e b7 b8 12 0a 28 ?? 00 00 06}  //weight: 30, accuracy: Low
        $x_20_2 = {11 0d 11 0f 02 12 06 7b ?? 00 00 04 6e 11 0f 6a d6 b7 91 9c 11 0f 17 d6 13 0f 11 0f 11 1a 31 e0}  //weight: 20, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_SXI_2147971966_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.SXI!MTB"
        threat_id = "2147971966"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "High"
    strings:
        $x_30_1 = "PSFNInjector" ascii //weight: 30
        $x_5_2 = "FAIL: OpenProcess error" ascii //weight: 5
        $x_5_3 = "FAIL: VirtualAllocEx error" ascii //weight: 5
        $x_5_4 = "FAIL: WriteProcessMemory error" ascii //weight: 5
        $x_5_5 = "FAIL: CreateRemoteThread error" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_SXJ_2147972120_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.SXJ!MTB"
        threat_id = "2147972120"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "40"
        strings_accuracy = "Low"
    strings:
        $x_30_1 = {28 01 00 00 06 ?? ?? 00 00 0a ?? ?? 28 ?? 00 00 0a ?? ?? 72 01 00 00 70 6f ?? 00 00 0a 72 1f 00 00 70 1f 18 6f ?? 00 00 0a 14}  //weight: 30, accuracy: Low
        $x_10_2 = "StealerPayload" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_BAV_2147972970_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.BAV!MTB"
        threat_id = "2147972970"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {13 36 11 12 ?? ?? 00 00 0a 13 13 11 13 ?? ?? 00 00 0a 13 37 2b 68 11 37 ?? ?? 00 00 0a 13 14 72 91 0f 00 70 13 15 11 14 72 1f 10 00 70 ?? ?? 00 00 0a 2c 18 11 14 72 1f 10 00 70 ?? ?? 00 00 0a ?? ?? 00 00 0a ?? ?? 00 00 0a 13 15 11 15 72 b9 0f 00 70 ?? ?? 00 00 0a 2d 1c 11 15 72 39 10 00 70}  //weight: 2, accuracy: Low
        $x_1_2 = "CreateRemoteThread" ascii //weight: 1
        $x_1_3 = "OpenProcess" ascii //weight: 1
        $x_1_4 = "VirtualAllocEx" ascii //weight: 1
        $x_1_5 = "WriteProcessMemory" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_AYB_2147973034_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.AYB!MTB"
        threat_id = "2147973034"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {11 06 11 05 8e 69 2f 2a 11 05 11 06 07 6f 30 00 00 0a 11 09 11 06 06 8e 69 5d 58 47 61 d2 9c 11 06 17 58 13 06 11 0c 17 58 13 0c 11 0c 08 19 5a 32 ce}  //weight: 5, accuracy: High
        $x_2_2 = "XOR_Loader.pdb" ascii //weight: 2
        $x_1_3 = "DecryptSafe" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_AYC_2147973036_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.AYC!MTB"
        threat_id = "2147973036"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {06 08 8f 53 00 00 01 25 47 07 08 07 8e 69 5d 91 61 d2 52 08 17 58 0c 08 06 8e 69 32 e3}  //weight: 5, accuracy: High
        $x_2_2 = "SELECT TotalPhysicalMemory FROM Win32_ComputerSystem" wide //weight: 2
        $x_1_3 = "WindowStyle Hidden -NonInteractive -Command Add-MpPreference -ExclusionPath" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_NYA_2147973043_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.NYA!MTB"
        threat_id = "2147973043"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {43 00 3a 00 5c 00 55 00 73 00 65 00 72 00 73 00 5c 00 56 00 49 00 43 00 54 00 4f 00 52 00 5c 00 44 00 6f 00 63 00 75 00 6d 00 65 00 6e 00 74 00 73 00 5c 00 43 00 72 00 79 00 70 00 74 00 6f 00 4f 00 62 00 66 00 75 00 73 00 63 00 61 00 74 00 6f 00 72 00 5f 00 4f 00 75 00 74 00 70 00 75 00 74 00 5c 00 [0-31] 2e 00 70 00 64 00 62 00}  //weight: 2, accuracy: Low
        $x_2_2 = {43 3a 5c 55 73 65 72 73 5c 56 49 43 54 4f 52 5c 44 6f 63 75 6d 65 6e 74 73 5c 43 72 79 70 74 6f 4f 62 66 75 73 63 61 74 6f 72 5f 4f 75 74 70 75 74 5c [0-31] 2e 70 64 62}  //weight: 2, accuracy: Low
        $x_1_3 = "GetProcAddress" ascii //weight: 1
        $x_1_4 = "FromBase64String" ascii //weight: 1
        $x_1_5 = "baseAddress" ascii //weight: 1
        $x_1_6 = "3D9B94A98B-76A8-4810-B1A0-4BE7C4F9C98DA2#" ascii //weight: 1
        $x_1_7 = "DESCryptoServiceProvider" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_2_*) and 5 of ($x_1_*))) or
            ((2 of ($x_2_*) and 3 of ($x_1_*))) or
            (all of ($x*))
        )
}

rule Trojan_MSIL_Injector_AHA_2147973721_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.AHA!MTB"
        threat_id = "2147973721"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "High"
    strings:
        $x_30_1 = {08 b7 7a 5c 56 19 34 e0 89 04 00 01 01 0e 03 20 00 01 04 20 01 01 08 05 20 02 0e 0e 0e 04 00 00 12 15 05 00 01 1d 05 0e 06 20 01 12 1d 1d 05}  //weight: 30, accuracy: High
        $x_20_2 = {04 20 00 12 21 06 20 02 1c 1c 1d 1c 08 01 00 08 00 00 00 00 00 1e 01 00 01 00 54 02 16}  //weight: 20, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_LRB_2147973739_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.LRB!MTB"
        threat_id = "2147973739"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_30_1 = {00 20 00 0c 00 00 28 20 00 00 0a 00 73 21 00 00 0a 0a 06 6f 22 00 00 0a 72 01 00 00 70 72 1b 00 00 70 6f 23 00 00 0a 00 06 72 3d 00 00 70 1f 09 8d 16 00 00 01 0b 07 16 72 7b 00 00 70 a2 07 17 1f 22 8c 0a 00 00 01 a2 07 18 72 7f 00 00 70 a2 07 19 1f 22 8c 0a 00 00 01 a2 07 1a 72 8b 00 00 70 a2 07 1b 1f 22 8c 0a 00 00 01 a2 07 1c 02 a2 07 1d 1f 22 8c 0a 00 00 01 a2 07 1e 72 8f 00 00 70 a2 07 28 24 00 00 0a 6f 25 00 00 0a 26 00 de 05 26 00 00 de 00 00 2a}  //weight: 30, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_MKB_2147973789_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.MKB!MTB"
        threat_id = "2147973789"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "WEBRAT_PAYLOAD_START" ascii //weight: 10
        $x_5_2 = "RunSimpleInjection" ascii //weight: 5
        $x_3_3 = "RunReflectiveInjection" ascii //weight: 3
        $x_2_4 = "RunProcessHollowing" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_ABYB_2147974672_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.ABYB!MTB"
        threat_id = "2147974672"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "17"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "XOR_Loader" ascii //weight: 3
        $x_3_2 = "RunHollow" ascii //weight: 3
        $x_2_3 = "VirtualAllocEx" ascii //weight: 2
        $x_2_4 = "WriteProcessMemory" ascii //weight: 2
        $x_2_5 = "NtUnmapViewOfSection" ascii //weight: 2
        $x_2_6 = "GetThreadContext" ascii //weight: 2
        $x_2_7 = "SetThreadContext" ascii //weight: 2
        $x_1_8 = "payload" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_WVN_2147976528_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.WVN!MTB"
        threat_id = "2147976528"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_4_1 = {00 00 00 00 02 00 00 01 57 b5 02 3c 09 0f 00 00 00 00 00 00 00 00 00 00 01 00 00 00 5e 00 00 00 2c 00 00 00 5a 00 00 00 8e 00 00 00 d8 00 00 00 87 00 00 00 1a 00 00 00 02 00 00 00 07 00 00 00 18 00 00 00 01 00 00 00 01 00 00 00 02 00 00 00 08 00 00 00 01 00 00 00 03 00 00 00 04 00 00 00 1b 00 00 00 02 00 00 00 08 00 00 00}  //weight: 4, accuracy: High
        $x_3_2 = "$16222ab6-0c5a-4597-9864-70bd30460184" ascii //weight: 3
        $x_1_3 = "GRACE.dll" ascii //weight: 1
        $x_1_4 = "EXECUTE" ascii //weight: 1
        $x_1_5 = "LAUNCH" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_WQT_2147976906_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.WQT!MTB"
        threat_id = "2147976906"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_4_1 = {00 00 00 00 02 00 00 01 57 b5 02 3c 09 0f 00 00 00 00 00 00 00 00 00 00 02 00 00 00 56 00 00 00 25 00 00 00 4b 00 00 00 79 00 00 00 d4 00 00 00 65 00 00 00 24 00 00 00 04 00 00 00 07 00 00 00 0f 00 00 00 01 00 00 00 01 00 00 00 02 00 00 00 08 00 00 00 02 00 00 00 04 00 00 00 03 00 00 00 1d 00 00 00 02 00 00 00 0a 00 00 00}  //weight: 4, accuracy: High
        $x_3_2 = "56898cc0-a4f9-4a53-88ac-7e9964bf221a" ascii //weight: 3
        $x_1_3 = "RACE.dll" ascii //weight: 1
        $x_1_4 = "EXECUTE" ascii //weight: 1
        $x_1_5 = "LAUNCH" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_WRA_2147976950_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.WRA!MTB"
        threat_id = "2147976950"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_4_1 = {00 00 00 00 02 00 40 01 57 fd 02 fc 09 0e 00 00 00 fa 25 33 00 16 00 00 02 00 00 00 37 00 00 00 1c 00 00 00 55 00 00 00 77 00 00 00 bd 00 00 00 48 00 00 00 06 00 00 00 1a 00 00 00 02 00 00 00 01 00 00 00 02 00 00 00 11 00 00 00 01 00 00 00 01 00 00 00 02 00 00 00 02 00 00 00 08 00 00 00 0e 00 00 00 02 00 00 00 02 00 00 00 19 00 00 00 06 00 00 00 0f 00 00 00 bc 88 d2 8d}  //weight: 4, accuracy: High
        $x_3_2 = "56898cc0-a4f9-4a53-88ac-7e9964bf221a" ascii //weight: 3
        $x_1_3 = "RACE.dll" ascii //weight: 1
        $x_1_4 = "EXECUTE" ascii //weight: 1
        $x_1_5 = "LAUNCH" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_WRB_2147976951_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.WRB!MTB"
        threat_id = "2147976951"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_4_1 = {00 00 00 00 02 00 00 01 57 b5 02 3c 09 0f 00 00 00 00 00 00 00 00 00 00 01 00 00 00 53 00 00 00 25 00 00 00 4b 00 00 00 79 00 00 00 d4 00 00 00 64 00 00 00 23 00 00 00 04 00 00 00 07 00 00 00 0e 00 00 00 01 00 00 00 01 00 00 00 02 00 00 00 08 00 00 00 01 00 00 00 03 00 00 00 03 00 00 00 1d 00 00 00 02 00 00 00 0a 00 00 00}  //weight: 4, accuracy: High
        $x_3_2 = "56898cc0-a4f9-4a53-88ac-7e9964bf221a" ascii //weight: 3
        $x_1_3 = "RACE.dll" ascii //weight: 1
        $x_1_4 = "EXECUTE" ascii //weight: 1
        $x_1_5 = "LAUNCH" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_WE_2147977070_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.WE!MTB"
        threat_id = "2147977070"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_6_1 = "$dd537754-7e8d-4aaf-b444-2a2cc12eb99f" ascii //weight: 6
        $x_1_2 = "FILEEE" ascii //weight: 1
        $x_1_3 = "WHORE" ascii //weight: 1
        $x_1_4 = "LAUNCHER" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_WE_2147977070_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.WE!MTB"
        threat_id = "2147977070"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_4_1 = {00 00 00 00 02 00 00 01 57 bd 02 3c 09 0e 00 00 00 fa 25 33 00 16 00 00 01 00 00 00 37 00 00 00 1c 00 00 00 55 00 00 00 77 00 00 00 bd 00 00 00 48 00 00 00 06 00 00 00 1a 00 00 00 02 00 00 00 02 00 00 00 11 00 00 00 01 00 00 00 01 00 00 00 02 00 00 00 02 00 00 00 01 00 00 00 02 00 00 00 19 00 00 00 06 00 00 00 0f 00 00 00}  //weight: 4, accuracy: High
        $x_3_2 = "$e8aac9d6-5115-47a8-8bd3-12afca9bd55d" ascii //weight: 3
        $x_1_3 = "RACER.dll" ascii //weight: 1
        $x_1_4 = "EXECUTE" ascii //weight: 1
        $x_1_5 = "LAUNCH" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_WE_2147977070_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.WE!MTB"
        threat_id = "2147977070"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {00 00 00 00 02 00 00 01 57 b5 02 3c 09 0f 00 00 00 00 00 00 00 00 00 00 ?? 00 00 00 ?? 00 00 00 27 00 00 00 4b 00 00 00 7a 00 00 00 d4 00 00 00 ?? 00 00 00 ?? 00 00 00 04 00 00 00 07 00 00 00 ?? 00 00 00 01 00 00 00 01 00 00 00 02 00 00 00 08 00 00 00 ?? 00 00 00 ?? 00 00 00 03 00 00 00 1f 00 00 00 02 00 00 00 0a 00 00 00}  //weight: 3, accuracy: Low
        $x_3_2 = "6ab8d6dd-ddbf-4439-8137-dad745e3fe98" ascii //weight: 3
        $x_1_3 = "RACERRR.dll" ascii //weight: 1
        $x_1_4 = "EXECUTE" ascii //weight: 1
        $x_1_5 = "LAUNCH" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_A_2147977348_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.A!MTB"
        threat_id = "2147977348"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "RS6b2b loader ready - process suspended" wide //weight: 2
        $x_2_2 = "RS6b4 WriteBootImage ok" wide //weight: 2
        $x_1_3 = "RS6b6 SMOKE shell ExitProcess@" wide //weight: 1
        $x_1_4 = "RS6b6 NtResumeProcess nt=0x" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_A_2147977348_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.A!MTB"
        threat_id = "2147977348"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "<HideOwnConsoleAfterInject>b__0" ascii //weight: 10
        $x_5_2 = "RS6c handoff_dbg missing (boot not writing / crash before entry)" wide //weight: 5
        $x_3_3 = "RS6b6h no pld - payload not started (kill unused hollow)" wide //weight: 3
        $x_2_4 = "CreateSuspendedHollowHost" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_LR_2147977425_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.LR!MTB"
        threat_id = "2147977425"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {02 17 8d 09 00 00 01 13 04 11 04 16 72 ?? ?? ?? ?? a2 11 04 17 6f 0c 00 00 0a 0a 73 0d 00 00 0a 0b 06 13 05 16 13 06 2b 37 11 05 11 06 9a 0c 08 28 0e 00 00 0a 2d 23 08 6f 0f 00 00 0a 18 30 03 08 2b 08 08 16 18 6f 10 00 00 0a 0d 07 09 1f 10 28 ?? ?? ?? ?? 6f 12 00 00 0a 11 06 17 58 13 06 11 06 11 05 8e 69 32 c1 07 6f 13 00 00 0a 2a}  //weight: 20, accuracy: Low
        $x_10_2 = {02 28 0e 00 00 0a 2c 07 16 8d 0d 00 00 01 2a 02 28 03 00 00 06 28 04 00 00 06 0a de 0a 26 16 8d 0d 00 00 01 0a de 00 06 2a}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_LR_2147977425_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.LR!MTB"
        threat_id = "2147977425"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {28 15 00 00 0a 72 63 00 00 70 6f 16 00 00 0a 0a 06 2d 02 de 48 02 18 18 16 73 17 00 00 0a 0b 20 00 40 01 00 8d 1e 00 00 01 0c 2b 09 07 08 16 09 6f 18 00 00 0a 06 08 16 08 8e 69 6f 19 00 00 0a 25 0d 16 30 e7 de 0a 07 2c 06 07 6f 1a 00 00 0a dc de 0a 06 2c 06 06 6f 1a 00 00 0a dc 2a}  //weight: 10, accuracy: High
        $x_20_2 = {70 28 08 00 00 0a 0b 07 28 03 00 00 06 de 03 26 de 00 07 28 0a 00 00 0a 2d 07 07 73 0b 00 00 0a 7a 72 53 00 00 70 0c 16 0d 2b 50 09 16 31 0c 08 72 55 00 00 70 28 0c 00 00 0a 0c 02 09 9a 13 04 11 04 1f 20 6f 0d 00 00 0a 16 32 22 72 59 00 00 70 11 04 72 59 00 00 70 72 5d 00 00 70 6f 0e 00 00 0a 72 59 00 00 70 28 0f 00 00 0a 13 04 08 11 04 28 0c 00 00 0a 0c 09 17 58 0d 09 02 8e 69 32 aa}  //weight: 20, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_LR_2147977425_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.LR!MTB"
        threat_id = "2147977425"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {12 01 7b 13 00 00 04 7e 0a 00 00 0a 03 8e 69 20 00 30 00 00 1a 28 02 00 00 06 13 04 11 04 7e 0a 00 00 0a 28 0b 00 00 0a 2c 2b 12 01 7b 13 00 00 04 17 28 08 00 00 06 26 12 01 7b 13 00 00 04 28 05 00 00 06 26 12 01 7b 14 00 00 04 28 05 00 00 06 26 1f fe 2a 12 01 7b 13 00 00 04 11 04 03 03 8e 69 12 05 28 03 00 00 06 2d 2b 12 01 7b 13 00 00 04 17 28 08 00 00 06 26 12 01 7b 13 00 00 04 28 05 00 00 06 26 12 01 7b 14 00 00 04 28 05 00 00 06 26 1f fd 2a 12 01 7b 13 00 00 04 11 04 03 8e 69 1f 20 12 06 28 04 00 00 06 2d 2b 12 01 7b 13 00 00 04 17 28 08 00 00 06 26 12 01}  //weight: 20, accuracy: High
        $x_10_2 = {12 00 fe 15 03 00 00 02 12 00 d0 03 00 00 02 28 07 00 00 0a 28 08 00 00 0a 7d 01 00 00 04 12 00 17 7d 0c 00 00 04 12 00 16 7d 0d 00 00 04 72 01 00 00 70 02 72 01 00 00 70 28 09 00 00 0a 0c 20 0c 00 00 08 0d 14 08 7e 0a 00 00 0a 7e 0a 00 00 0a 16 09 7e 0a 00 00 0a 14 12 00 12 01 28 01 00 00 06 2d 02 15}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_LR_2147977425_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.LR!MTB"
        threat_id = "2147977425"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {14 11 06 6f 11 00 00 0a a5 15 00 00 01 13 07 11 07 2d 02 16 2a 11 06 1e 9a 0a 11 06 1f 09 9a 0b 07 72 67 03 00 70 28 07 00 00 06 a5 14 00 00 01 13 08 07 72 79 03 00 70 28 07 00 00 06 a5 14 00 00 01 13 09 7e 02 00 00 04 72 97 00 00 70 6f 0b 00 00 0a 13 0a 11 0a 72 89 03 00 70 6f 21 00 00 0a 13 0b 11 0b 14 1b 8d 01 00 00 01 13 18 11 18 16 11 08 8c 14 00 00 01 a2 11 18 17 7e 22 00 00 0a 8c 14 00 00 01 a2 11 18 18 03 8e 69 8c 13 00 00 01 a2 11 18 19 20 00 30 00 00 8c 13 00 00 01 a2 11 18 1a 1f 40 8c 13 00 00 01 a2 11 18 6f 11 00 00 0a}  //weight: 20, accuracy: High
        $x_10_2 = {7e 22 00 00 0a 28 23 00 00 0a 2c 0b 11 08 11 09 28 0b 00 00 06 16 2a 7e 03 00 00 04 72 cb 00 00 70 6f 0b 00 00 0a 13 0d 11 0d 11 08 11 0c 03 28 0a 00 00 06 13 0e 11 0e 2d 0b 11 08 11 09 28 0b 00 00 06 16 2a 7e 04 00 00 04 72 ff 00 00 70 6f 0b 00 00 0a 13 0f 11 0f 72 a7 03 00 70 6f 21 00 00 0a 13 10 11 10 14 19 8d 01 00 00 01 13 19 11 19 16 11 0c 8c 14 00 00 01 a2 11 19 17 11 09 8c 14 00 00 01 a2 11 19 18 7e 24 00 00 0a 8c 16 00 00 01 a2 11 19 6f 11 00 00 0a a5 15 00 00 01 13 11 11 11 2d 0b 11 08 11 09 28 0b 00 00 06 16 2a 7e}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_AA_2147977487_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.AA!MTB"
        threat_id = "2147977487"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_15_1 = {2b 0f 06 07 20 ?? ?? ?? ?? 07 61 d2 9c 07 17 58 0b 07 06 8e 69 32 eb}  //weight: 15, accuracy: Low
        $x_5_2 = {02 11 0f 91 07 11 0f 91 2e 0d 16 8d ?? ?? ?? 01 13 10 dd ?? ?? ?? ?? 11 0f 17 58 13 0f 11 0f 1e}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_WZ_2147977527_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.WZ!MTB"
        threat_id = "2147977527"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_3_1 = {00 00 00 00 02 00 00 01 57 3d 02 1c 09 0f 00 00 00 fa 01 33 00 02 00 00 01 00 00 00 3e 00 00 00 19 00 00 00 36 00 00 00 4b 00 00 00 9c 00 00 00 55 00 00 00 06 00 00 00 1a 00 00 00 02 00 00 00 0d 00 00 00 01 00 00 00 01 00 00 00 02 00 00 00 01 00 00 00 02 00 00 00 01 00 00 00 0e 00 00 00 01 00 00 00 0a 00 00 00}  //weight: 3, accuracy: High
        $x_3_2 = "$75e6a5f1-bce2-42f2-969b-fc9cb7cfe3d1" ascii //weight: 3
        $x_1_3 = "RAC.dll" ascii //weight: 1
        $x_1_4 = "EXECUTE" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_WY_2147977528_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.WY!MTB"
        threat_id = "2147977528"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_3_1 = {00 00 00 00 02 00 00 01 57 bd 02 3c 09 0e 00 00 00 fa 25 33 00 16 00 00 01 00 00 00 37 00 00 00 1c 00 00 00 55 00 00 00 77 00 00 00 bd 00 00 00 48 00 00 00 06 00 00 00 1a 00 00 00 02 00 00 00 02 00 00 00 11 00 00 00 01 00 00 00 01 00 00 00 02 00 00 00 02 00 00 00 01 00 00 00 02 00 00 00 19 00 00 00 06 00 00 00 0f 00 00 00}  //weight: 3, accuracy: High
        $x_3_2 = "$75e6a5f1-bce2-42f2-969b-fc9cb7cfe3d1" ascii //weight: 3
        $x_1_3 = "RAC.dll" ascii //weight: 1
        $x_1_4 = "EXECUTE" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_B_2147977751_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.B!MTB"
        threat_id = "2147977751"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Injection.dll" wide //weight: 1
        $x_1_2 = "Injection.Techniques" wide //weight: 1
        $x_1_3 = "Process {0} has no threads. Aborting." wide //weight: 1
        $x_1_4 = "QueueUserAPC uses early bird injection and requires the thread to be in an initialized state." wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_MY_2147977878_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.MY!MTB"
        threat_id = "2147977878"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "75e6a5f1-bce2-42f2-969b-fc9cb7cfe3d1" ascii //weight: 3
        $x_3_2 = {00 00 00 00 02 00 00 01 57 b5 02 3c 09 0f 00 00 00 00 00 00 00 00 00 00 01 00 00 00 53 00 00 00 25 00 00 00 4b 00 00 00 b5 00 00 00 e3 00 00 00 64 00 00 00 23 00 00 00 04 00 00 00 07 00 00 00 0f 00 00 00 01 00 00 00 01 00 00 00 02 00 00 00 08 00 00 00 01 00 00 00 03 00 00 00 03 00 00 00 1d 00 00 00 02 00 00 00 0a 00 00 00}  //weight: 3, accuracy: High
        $x_1_3 = "RAC.dll" ascii //weight: 1
        $x_1_4 = "EXECUTE" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_ME_2147978097_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.ME!MTB"
        threat_id = "2147978097"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "High"
    strings:
        $x_6_1 = {00 00 00 00 02 00 00 01 57 b5 02 3c 09 0f 00 00 00 00 00 00 00 00 00 00 01 00 00 00 5f 00 00 00 36 00 00 00 59 00 00 00 a2 00 00 00 05 01 00 00 87 00 00 00 1a 00 00 00 02 00 00 00 07 00 00 00 23 00 00 00 01 00 00 00 01 00 00 00 02 00 00 00 08 00 00 00 01 00 00 00 03 00 00 00 04 00 00 00 1d 00 00 00 02 00 00 00 08 00 00 00}  //weight: 6, accuracy: High
        $x_3_2 = "$b5ca6bc5-466d-4b35-9e94-1eb5c575776e" ascii //weight: 3
        $x_1_3 = "WHORE" ascii //weight: 1
        $x_1_4 = "LAUNCHER" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_ME_2147978097_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.ME!MTB"
        threat_id = "2147978097"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "$6f5de052-f32c-4167-96cc-36343c27a8bd" ascii //weight: 3
        $x_3_2 = {00 00 00 00 02 00 00 01 57 bd 02 3c 09 0e 00 00 00 fa 25 33 00 16 00 00 01 00 00 00 38 00 00 00 19 00 00 00 58 00 00 00 6e 00 00 00 ab 00 00 00 49 00 00 00 09 00 00 00 18 00 00 00 02 00 00 00 02 00 00 00 11 00 00 00 01 00 00 00 01 00 00 00 02 00 00 00 02 00 00 00 01 00 00 00 02 00 00 00 16 00 00 00 06 00 00 00 0d 00 00 00}  //weight: 3, accuracy: High
        $x_1_3 = "SHEEP.dll" ascii //weight: 1
        $x_1_4 = "Runner" ascii //weight: 1
        $x_1_5 = "LAUNCH" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_ZE_2147979765_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.ZE!MTB"
        threat_id = "2147979765"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "$02685f22-b4a7-47c4-a464-0b0cc6bbaa3a" ascii //weight: 3
        $x_3_2 = {00 00 00 02 00 40 01 57 dd a2 fd 09 0e 00 00 00 fa 25 33 00 16 00 00 02 00 00 00 35 00 00 00 1c 00 00 00 5c 00 00 00 79 00 00 00 be 00 00 00 46 00 00 00 0a 00 00 00 10 00 00 00 01 00 00 00 02 00 00 00 14 00 00 00 01 00 00 00 01 00 00 00 01 00 00 00 01 00 00 00 01 00 00 00 02 00 00 00 02 00 00 00 0a 00 00 00 0e 00 00 00 02 00 00 00 02 00 00 00 19 00 00 00 06 00 00 00 0d 00 00 00 36 5c a2 b0}  //weight: 3, accuracy: High
        $x_1_3 = "SWEETEST.dll" ascii //weight: 1
        $x_1_4 = "WHORE" ascii //weight: 1
        $x_1_5 = "LAUNCH" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_D_2147979772_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.D!MTB"
        threat_id = "2147979772"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "16"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {28 1f 00 00 0a 72 7d 01 00 70 28 20 00 00 0a 28 21 00 00 0a 13 12 11 12 11 0e 28 22 00 00 0a 72 87 01 00 70 11 12 28 04 00 00 0a}  //weight: 10, accuracy: High
        $x_2_2 = "JeisAlive.Loader" ascii //weight: 2
        $x_2_3 = "[M4] HMAC verified, decrypting AES-CBC..." wide //weight: 2
        $x_2_4 = "[M5] Writing client exe to temp (" wide //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_TE_2147979850_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.TE!MTB"
        threat_id = "2147979850"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_3_1 = {00 00 00 00 02 00 00 01 57 7d a2 1d 09 1f 00 00 00 fa 01 33 00 02 00 00 01 00 00 00 8f 00 00 00 31 00 00 00 5b 00 00 00 c4 00 00 00 9b 01 00 00 09 01 00 00 05 00 00 00 4f 00 00 00 04 00 00 00 01 00 00 00 22 00 00 00 02 00 00 00 03 00 00 00 04 00 00 00 03 00 00 00 06 00 00 00 0e 00 00 00 01 00 00 00 06 00 00 00 01 00 00 00 22 00 00 00 01 00 00 00 1b 00 00 00 01 00 00 00}  //weight: 3, accuracy: High
        $x_3_2 = "$e298ec96-29bc-469d-8027-4b8f685b3955" ascii //weight: 3
        $x_1_3 = "myprogram" ascii //weight: 1
        $x_1_4 = "Homees" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_YE_2147979912_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.YE!MTB"
        threat_id = "2147979912"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "$02685f22-b4a7-47c4-a464-0b0cc6bbaa3a" ascii //weight: 3
        $x_3_2 = {00 00 00 00 02 00 00 01 57 9d a2 3d 09 0e 00 00 00 fa 25 33 00 16 00 00 01 00 00 00 35 00 00 00 1c 00 00 00 5c 00 00 00 79 00 00 00 be 00 00 00 46 00 00 00 0a 00 00 00 10 00 00 00 02 00 00 00 14 00 00 00 01 00 00 00 01 00 00 00 01 00 00 00 01 00 00 00 01 00 00 00 02 00 00 00 02 00 00 00 01 00 00 00 02 00 00 00 19 00 00 00 06 00 00 00 0d 00 00 00}  //weight: 3, accuracy: High
        $x_1_3 = "SWEETEST.dll" ascii //weight: 1
        $x_1_4 = "WHORE" ascii //weight: 1
        $x_1_5 = "LAUNCH" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_RE_2147979963_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.RE!MTB"
        threat_id = "2147979963"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "$a0e26ed3-92d1-44b0-a31e-55ccf748b3ca" ascii //weight: 3
        $x_3_2 = {00 00 00 00 02 00 40 01 57 fd 02 fc 09 0e 00 00 00 fa 25 33 00 16 00 00 02 00 00 00 38 00 00 00 1b 00 00 00 64 00 00 00 80 00 00 00 da 00 00 00 48 00 00 00 15 00 00 00 1a 00 00 00 02 00 00 00 01 00 00 00 02 00 00 00 1b 00 00 00 01 00 00 00 01 00 00 00 02 00 00 00 02 00 00 00 0a 00 00 00 0c 00 00 00 02 00 00 00 02 00 00 00 18 00 00 00 06 00 00 00 0f 00 00 00 d9 ee 87 b6}  //weight: 3, accuracy: High
        $x_1_3 = "GHOSTED" ascii //weight: 1
        $x_1_4 = "EXECUTE" ascii //weight: 1
        $x_1_5 = "LAUNCH" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_E_2147980910_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.E!MTB"
        threat_id = "2147980910"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "[*] Spawning suspended process..." wide //weight: 1
        $x_1_2 = "[*] Unmapping original image..." wide //weight: 1
        $x_1_3 = "[*] Allocating memory for payload..." wide //weight: 1
        $x_1_4 = "[+] Payload hollowed. Resuming process..." wide //weight: 1
        $x_1_5 = "HollowInjector" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_F_2147981055_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.F!MTB"
        threat_id = "2147981055"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {7b 6e 00 00 0a 08 7b 6f 00 00 0a 08 7b 70 00 00 0a 18 14 02 28 5f 00 00 0a 02}  //weight: 20, accuracy: High
        $x_10_2 = {03 02 28 38 00 00 0a 6f 5b 00 00 0a 04 6f 5c 00 00 0a 0a de 05}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_H_2147981688_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.H!MTB"
        threat_id = "2147981688"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "S11 CreateProcess fail gle=" wide //weight: 1
        $x_1_2 = "S12 NtQuery PEB fail" wide //weight: 1
        $x_1_3 = "S12 NtUnmap" wide //weight: 1
        $x_1_4 = "S13 VirtualAllocEx fail gle=" wide //weight: 1
        $x_1_5 = "S14 WriteProcessMemory fail gle=" wide //weight: 1
        $x_1_6 = "S14 image=" wide //weight: 1
        $x_1_7 = "S15 ThreadContext fail gle=" wide //weight: 1
        $x_1_8 = "S15 SetThreadContext ip=" wide //weight: 1
        $x_1_9 = "S16 ResumeThread" wide //weight: 1
        $x_1_10 = "S17 hostDied:" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_MCY_2147982506_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.MCY!MTB"
        threat_id = "2147982506"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "fsdgsrxd.Resources.resource" ascii //weight: 1
        $x_1_2 = "System.Windows.Application" wide //weight: 1
        $x_1_3 = "31bf3856ad364e35" wide //weight: 1
        $x_1_4 = "Shutdown" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_I_2147984487_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.I!MTB"
        threat_id = "2147984487"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "25"
        strings_accuracy = "High"
    strings:
        $x_15_1 = {28 03 00 00 06 13 0a 1f 30 8d 12 00 00 01 13 0b 12 08 7b 3b 00 00 04 11 0a 11 0b 1f 30 28 13 00 00 0a 12 0c 28 02 00 00 06}  //weight: 15, accuracy: High
        $x_10_2 = {12 12 7e 0f 00 00 0a 7e 0f 00 00 0a 12 13 17 16 1f 20 28 0a 00 00 06}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_J_2147985389_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.J!MTB"
        threat_id = "2147985389"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {11 05 11 06 28 09 00 00 06 2d 02 16 2a 0f 00 7b 05 00 00 04 12 00 7b 3b 00 00 04 1f 10 6a 58 28 15 00 00 0a 12 08 28 17 00 00 0a 28 18 00 00 0a 1e 12 09 28 0e 00 00 06}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Injector_L_2147985545_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Injector.L!MTB"
        threat_id = "2147985545"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Injector"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {8e 69 12 19 28 08 00 00 06 2c 08 11 19 11 16 8e 69 2e 0b 72 b4 02 00 70 73 1e 00 00 0a 7a 12 17 28 25 00 00 0a 11 06 6e 58 13 1a 11 05 2c 10 11 14 20 80 00 00 00 11 1a 28 2b 00 00 0a}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

