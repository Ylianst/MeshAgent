/*
Copyright 2019-2021 Intel Corporation

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

// trimIdentifiers() removed, only the full get() used it
// trimResults() removed, only the full get() used it
// brief() removed, nothing called it

// dataHandler() removed, only the full get() used it

// id is a sysctl name, or on OpenBSD, which has no sysctlbyname(), the numbers after CTL_HW
function sysctl(id)
{
    var GM = require('_GenericMarshal');
    var libc = sysctl.libc ? sysctl.libc : (sysctl.libc = GM.CreateNativeProxy());
    var val = GM.CreateVariable(1024);
    var len = GM.CreateVariable(GM.PointerSize);
    len.toBuffer().writeUInt32LE(1024);

    if (typeof (id) == 'string')
    {
        if (!libc.sysctlbyname) { libc.CreateMethod('sysctlbyname'); }
        return (libc.sysctlbyname(GM.CreateVariable(id), val, len, 0, 0).Val == 0 ? val : null);
    }

    var ids = [6].concat(id); // CTL_HW
    var mib = GM.CreateVariable(4 * ids.length);
    for (var i = 0; i < ids.length; ++i) { mib.Deref(4 * i, 4).toBuffer().writeUInt32LE(ids[i]); }
    if (!libc.sysctl) { libc.CreateMethod('sysctl'); }
    return (libc.sysctl(mib, ids.length, val, len, 0, 0).Val == 0 ? val : null);
}

// OpenBSD reports freebsd as its platform, and is the one without sysctlbyname()
function isOpenBSD()
{
    if (isOpenBSD.cached == null)
    {
        try { require('_GenericMarshal').CreateNativeProxy().CreateMethod('sysctlbyname'); isOpenBSD.cached = false; }
        catch (e) { isOpenBSD.cached = true; }
    }
    return (isOpenBSD.cached);
}

// linux_identifiers() removed, get() returns an empty result

function linux_vmIdentifiers()
{
    var ret = { identifiers: {} };
    function dmi(name)
    {
        try { return (require('fs').readFileSync('/sys/class/dmi/id/' + name).toString().trim()); } catch (e) { return (null); }
    }

    ret.identifiers.bios_vendor = dmi('bios_vendor');
    ret.identifiers.board_vendor = dmi('board_vendor');
    ret.identifiers.board_name = dmi('board_name');
    ret.sys_vendor = dmi('sys_vendor');

    return (ret);
}
// windows_wmic_results() removed, nothing called it

// windows_volumes() removed, volumes_promise() returns no volumes

// windows_identifiers() removed, get() returns an empty result

function windows_vmIdentifiers()
{
    var reg = require('win-registry');
    var ret = { identifiers: {} };
    function bios(name)
    {
        try { return (reg.QueryKey(reg.HKEY.LocalMachine, 'HARDWARE\\DESCRIPTION\\System\\BIOS', name)); } catch (e) { return (null); }
    }

    ret.identifiers.bios_vendor = bios('BIOSVendor');
    ret.identifiers.board_vendor = bios('BaseBoardManufacturer');
    ret.identifiers.board_name = bios('BaseBoardProduct');
    ret.sys_vendor = bios('SystemManufacturer');

    return (ret);
}
// macos_identifiers() removed, get() returns an empty result

function macos_vmIdentifiers()
{
    var val = sysctl('kern.hv_vmm_present');
    if (val) { return ({ identifiers: {}, vm: val.toBuffer().readUInt32LE() != 0 }); }

    // Before macOS 11
    val = sysctl('machdep.cpu.features');
    return ({ identifiers: {}, vm: val != null && val.String.split(' ').indexOf('VMM') >= 0 });
}

function bsd_vmIdentifiers()
{
    var ret = { identifiers: {} };
    var val = null;

    if (!isOpenBSD())
    {
        val = sysctl('kern.vm_guest');
        ret.vm = val != null && val.String != 'none';
        return (ret);
    }

    val = sysctl(14); // HW_VENDOR
    if (val) { ret.sys_vendor = val.String; }
    val = sysctl(15); // HW_PRODUCT
    if (val) { ret.identifiers.board_name = val.String; }

    return (ret);
}

// hexToAscii() removed, only the full get() used it

// win_chassisType() removed, chassisType() returns 2 (unknown)

// win_systemType() removed, systemType() returns 1 (desktop)

// win_formFactor() removed, formFactor() returns 'DESKTOP'

// Nothing calls get() and the windows extras, so they return empty results instead of starting child processes
function emptyIdentifiers()
{
    var ret = { identifiers: {} };
    ret[process.platform == 'win32' ? 'windows' : process.platform] = {};
    return (ret);
}

var vmIdentifiers;
switch(process.platform)
{
    case 'linux':
        module.exports = { _ObjectID: 'identifiers', get: emptyIdentifiers };
        vmIdentifiers = linux_vmIdentifiers;
        break;
    case 'win32':
        module.exports = { _ObjectID: 'identifiers', get: emptyIdentifiers, chassisType: function () { return (2); }, formFactor: function () { return ('DESKTOP'); }, systemType: function () { return (1); } };
        vmIdentifiers = windows_vmIdentifiers;
        break;
    case 'darwin':
        module.exports = { _ObjectID: 'identifiers', get: emptyIdentifiers };
        vmIdentifiers = macos_vmIdentifiers;
        break;
    case 'freebsd': // OpenBSD reports freebsd too
        module.exports = { get: function () { throw ('Unsupported Platform'); } };
        vmIdentifiers = bsd_vmIdentifiers;
        break;
    default:
        module.exports = { get: function () { throw ('Unsupported Platform'); } };
        vmIdentifiers = module.exports.get;
        break;
}
module.exports.isDocker = function isDocker()
{
    return (process.platform == 'linux' && require('fs').existsSync('/.dockerenv'));
};
module.exports.isBatteryPowered = function isBatteryOperated()
{
    if (isBatteryOperated.cached != null) { return (isBatteryOperated.cached); }

    var ret = false;
    switch(process.platform)
    {
        default:
            break;
        case 'linux':
            var devices = [];
            try { devices = require('fs').readdirSync('/sys/class/power_supply'); } catch (e) { }
            for (var i in devices)
            {
                try { ret = require('fs').readFileSync('/sys/class/power_supply/' + devices[i] + '/type').toString().trim() == 'Battery'; } catch (e) { }
                if (ret) { break; }
            }
            break;
        case 'win32':
            var GM = require('_GenericMarshal');
            var stats = GM.CreateVariable(12);
            var kernel32 = GM.CreateNativeProxy('Kernel32.dll');
            kernel32.CreateMethod('GetSystemPowerStatus');
            if (kernel32.GetSystemPowerStatus(stats).Val != 0)
            {
                if(stats.toBuffer()[1] != 128 && stats.toBuffer()[1] != 255)
                {
                    ret = true;
                }
                else
                {
                    // No Battery detected, so lets check if there is supposed to be one
                    try
                    {
                        var powrprof = GM.CreateNativeProxy('PowrProf.dll');
                        powrprof.CreateMethod('PowerDeterminePlatformRole');
                        ret = powrprof.PowerDeterminePlatformRole().Val == 2; // PlatformRoleMobile
                    }
                    catch (e) { }
                }
            }
            break;
        case 'freebsd':
            var val;
            if (!isOpenBSD())
            {
                val = sysctl('hw.acpi.battery.units');
                ret = val != null && val.toBuffer().readUInt32LE() > 0;
                break;
            }

            // OpenBSD lists a battery as an acpibat sensor device
            // The numbers have gaps, a gap fails with ENXIO (6) and the end with ENOENT
            var libc = sysctl.libc ? sysctl.libc : (sysctl.libc = require('_GenericMarshal').CreateNativeProxy());
            if (!libc.__errno) { libc.CreateMethod('__errno'); }
            for (var i = 0; i < 256 && !ret; ++i)
            {
                val = sysctl([11, i]); // HW_SENSORS
                if (val != null) { ret = val.Deref(4, 16).String.startsWith('acpibat'); continue; }
                if (libc.__errno().Deref(0, 4).toBuffer().readInt32LE() != 6) { break; }
            }
            break;
        case 'darwin':
            try
            {
                var GM = require('_GenericMarshal');
                var iokit = GM.CreateNativeProxy('/System/Library/Frameworks/IOKit.framework/IOKit');
                iokit.CreateMethod('IOServiceMatching');
                iokit.CreateMethod('IOServiceGetMatchingService');
                iokit.CreateMethod('IOObjectRelease');
                var battery = iokit.IOServiceGetMatchingService(0, iokit.IOServiceMatching(GM.CreateVariable('AppleSmartBattery')));
                if (battery.Val != 0) { ret = true; iokit.IOObjectRelease(battery); }
            }
            catch (e) { }
            break;
    }
    isBatteryOperated.cached = ret;
    return (ret);
};
module.exports.isVM = function isVM()
{
    if (isVM.cached != null) { return (isVM.cached); }

    var ret = false;
    var id = vmIdentifiers();
    if (id.sys_vendor)
    {
        switch (id.sys_vendor)
        {
            case 'VMware, Inc.':
            case 'QEMU':
            case 'Xen':
                ret = true;
                break;
            default:
                break;
        }
    }
    if (id.vm) { ret = true; }
    if (id.identifiers.bios_vendor)
    {
        switch(id.identifiers.bios_vendor)
        {
            case 'VMware, Inc.':
            case 'Xen':
            case 'SeaBIOS':
            case 'EFI Development Kit II / OVMF':
            case 'Proxmox distribution of EDK II':
                ret = true;
                break;
            default:
                break;
        }
    }
    if (id.identifiers.board_vendor && id.identifiers.board_vendor == 'VMware, Inc.') { ret = true; }
    if (id.identifiers.board_name)
    {
        switch (id.identifiers.board_name)
        {
            case 'VirtualBox':
            case 'Virtual Machine':
                ret = true;
                break;
            default:
                break;
        }
    }

    if (!ret) { ret = this.isDocker(); }
    isVM.cached = ret;
    return (ret);
};

if (process.platform == 'win32')
{
    module.exports.volumes_promise = function () { return (new (require('promise'))(function (res) { res({}); })); };
}

// bios_date = BIOS->ReleaseDate
// bios_vendor = BIOS->Manufacturer
// bios_version = BIOS->SMBIOSBIOSVersion
// board_name = BASEBOARD->Product = ioreg/board-id
// board_serial = BASEBOARD->SerialNumber = ioreg/serial-number | ioreg/IOPlatformSerialNumber
// board_vendor = BASEBOARD->Manufacturer = ioreg/manufacturer
// board_version = BASEBOARD->Version

