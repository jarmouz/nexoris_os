"""OVF descriptor produced by scripts/vm/export_vm.py."""

import importlib.util
import xml.etree.ElementTree as ET
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("export_vm", REPO / "scripts/vm/export_vm.py")
export_vm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(export_vm)

OVF = "{http://schemas.dmtf.org/ovf/envelope/1}"
RASD = "{http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_ResourceAllocationSettingData}"
VMW = "{http://www.vmware.com/schema/ovf}"


def descriptor(tmp_path):
    vmdk = tmp_path / "x-disk1.vmdk"
    vmdk.write_bytes(b"\0" * 512)
    return ET.fromstring(export_vm.build_ovf("x", "1.0", vmdk, 40 * 2**30, 4, 8192))


def test_hardware_items_are_ovf_elements(tmp_path):
    root = descriptor(tmp_path)
    hw = root.find(f"{OVF}VirtualSystem/{OVF}VirtualHardwareSection")
    children = [c.tag for c in hw]
    assert "Item" not in children                     # a namespace-less Item is ignored by importers
    items = hw.findall(f"{OVF}Item")
    types = {i.findtext(f"{RASD}ResourceType"): i for i in items}
    assert set(types) == {"3", "4", "20", "17", "10", "23"}
    assert types["3"].findtext(f"{RASD}VirtualQuantity") == "4"
    assert types["4"].findtext(f"{RASD}VirtualQuantity") == "8192"
    assert types["20"].findtext(f"{RASD}ResourceSubType") == "AHCI"
    assert types["17"].findtext(f"{RASD}Parent") == types["20"].findtext(f"{RASD}InstanceID")
    assert types["10"].findtext(f"{RASD}ResourceSubType") == "E1000"
    assert types["10"].findtext(f"{RASD}Connection") == "NAT"


def test_rasd_elements_are_alphabetical(tmp_path):
    for item in descriptor(tmp_path).iter(f"{OVF}Item"):
        names = [c.tag.split("}")[1] for c in item]
        assert names == sorted(names)


def test_disk_firmware_and_account_notice(tmp_path):
    root = descriptor(tmp_path)
    disk = root.find(f"{OVF}DiskSection/{OVF}Disk")
    assert disk.get(f"{OVF}capacity") == str(40 * 2**30)
    assert disk.get(f"{OVF}format").endswith("#streamOptimized")
    fw = root.find(f".//{VMW}Config[@{VMW}key='firmware']")
    assert fw.get(f"{VMW}value") == "efi"
    note = root.findtext(f".//{OVF}AnnotationSection/{OVF}Annotation")
    assert "nexoris / nexoris" in note and "change the password" in note
