/*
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

#ifndef MAC_PERMISSIONS_H_
#define MAC_PERMISSIONS_H_

// Returns which permissions this process has, as a combination of MACPERM_SCREEN and MACPERM_INPUT
int macperm_granted(void);
// What the prompt does with its own process once Screen Recording was granted, which only a new process can use
#define MACPERM_PROMPT_RESTART 1		// The LaunchAgent, restarted through launchd
#define MACPERM_PROMPT_EXIT 2			// The -kvm0 child, the next session starts a new one
void macperm_prompt_start(int onGrant);
void macperm_watch_start(void);
void macperm_prefs_prepare(void);
int macperm_session_on_console(void);

#endif /* MAC_PERMISSIONS_H_ */
