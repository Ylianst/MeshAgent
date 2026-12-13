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

// Kept so older scripts that require it still load (like meshcmd amtconfig), use computer-identifiers if available
function tryCI(name, fallback, args)
{
    try { var ci = require('computer-identifiers'); return (ci[name].apply(ci, args)); } catch (ex) { return (fallback); }
}

function emptyIdentifiers()
{
    var ret = { identifiers: {} };
    ret[process.platform == 'win32' ? 'windows' : process.platform] = {};
    return (ret);
}

module.exports =
{
    _ObjectID: 'identifiers',
    get: function get() { return (tryCI('get', emptyIdentifiers(), arguments)); },
    isVM: function isVM() { return (tryCI('isVM', false, arguments)); },
    isBatteryPowered: function isBatteryPowered() { return (tryCI('isBatteryPowered', false, arguments)); },
    isDocker: function isDocker() { return (tryCI('isDocker', false, arguments)); }
};

if (process.platform == 'win32')
{
    module.exports.chassisType = function chassisType() { return (tryCI('chassisType', 2, arguments)); }; // 2 is Unknown
    module.exports.formFactor = function formFactor() { return (tryCI('formFactor', 'DESKTOP', arguments)); };
    module.exports.systemType = function systemType() { return (tryCI('systemType', 1, arguments)); }; // 1 is Desktop
    module.exports.volumes_promise = function volumes_promise() { return (new (require('promise'))(function (res) { res({}); })); };
}
