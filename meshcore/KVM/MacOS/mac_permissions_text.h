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

#ifndef MAC_PERMISSIONS_TEXT_H_
#define MAC_PERMISSIONS_TEXT_H_

#include <CoreFoundation/CoreFoundation.h>

// The agent's own texts in the permission dialogs, one entry per language. The values for %1$@ and up can be put in another order in a translation.
// A language needs every text. English comes first, because it is used when none of the user's languages is here.
typedef struct macperm_text_set
{
	CFStringRef language;
	// The first dialog. %1$@ is the program.
	CFStringRef introHeader, introBoth, introInput, introScreen, introSteps, introAdmin;
	CFStringRef buttonContinue, buttonNotNow, buttonNever;
	// The window for one switch. %1$@ is the pane, %2$@ the program.
	CFStringRef switchHeader, switchSettings, switchPreferences, switchAdmin, switchCloses, switchStale;
	CFStringRef buttonSkip, buttonSettings, buttonPreferences;
	// The steps since macOS 27.3. %1$@ is the program, %2$@ to %7$@ are names from System Settings.
	CFStringRef addHeader, addIntro, addSteps, addAdmin, addCloses, buttonClose;
	// The pane names for a macOS where they cannot be read from System Settings, such as 10.15 to 12
	CFStringRef paneScreen, paneInput;
} macperm_text_set;

static const macperm_text_set g_macpermTexts[] =
{
	{
		.language = CFSTR("en"),
		.introHeader = CFSTR("Remote desktop needs your permission"),
		.introBoth = CFSTR("To show this screen and use the mouse and keyboard in a remote session, \"%1$@\" needs your permission."),
		.introInput = CFSTR("To use the mouse and keyboard in a remote session, \"%1$@\" needs your permission."),
		.introScreen = CFSTR("To show this screen in a remote session, \"%1$@\" needs your permission."),
		.introSteps = CFSTR("After Continue, you are guided through it step by step."),
		.introAdmin = CFSTR("You need an administrator's name and password."),
		.buttonContinue = CFSTR("Continue"),
		.buttonNotNow = CFSTR("Not now"),
		.buttonNever = CFSTR("Don't ask again"),
		.switchHeader = CFSTR("Turn on %1$@"),
		.switchSettings = CFSTR("In System Settings, Privacy & Security, %1$@, turn on \"%2$@\"."),
		.switchPreferences = CFSTR("In System Preferences, Security & Privacy, Privacy, %1$@, turn on \"%2$@\"."),
		.switchAdmin = CFSTR("macOS then asks for an administrator's name and password."),
		.switchCloses = CFSTR("This window closes after a few seconds, the agent notices the switch by itself."),
		.switchStale = CFSTR("If it is already on, remove it with the - button and add it again with +. A switch from an older version of the agent stays on in the list but no longer counts."),
		.buttonSkip = CFSTR("Skip"),
		.buttonSettings = CFSTR("Open Settings"),
		.buttonPreferences = CFSTR("Open Preferences"),
		.addHeader = CFSTR("Allow mouse and keyboard"),
		.addIntro = CFSTR("Remote control needs access to your whole Mac. Only continue if you trust the people who support it."),
		.addSteps = CFSTR(
			"1. Click + and choose \"%1$@\" under \"%2$@\".\n"
			"2. Choose \"%3$@\", not \"%4$@\".\n"
			"3. Read each point and click its red \"%5$@\" button. It then changes to \"%6$@\".\n"
			"4. When all points are done, click \"%7$@\"."),
		.addAdmin = CFSTR("macOS asks for an administrator's name and password."),
		.addCloses = CFSTR("This window closes by itself when it is done."),
		.buttonClose = CFSTR("Close"),
		.paneScreen = CFSTR("Screen Recording"),
		.paneInput = CFSTR("Accessibility"),
	},
	{
		.language = CFSTR("nl"),
		.introHeader = CFSTR("Extern bureaublad heeft je toestemming nodig"),
		.introBoth = CFSTR("Om tijdens een externe sessie dit scherm te tonen en de muis en het toetsenbord te bedienen, heeft \"%1$@\" je toestemming nodig."),
		.introInput = CFSTR("Om tijdens een externe sessie de muis en het toetsenbord te bedienen, heeft \"%1$@\" je toestemming nodig."),
		.introScreen = CFSTR("Om tijdens een externe sessie dit scherm te tonen, heeft \"%1$@\" je toestemming nodig."),
		.introSteps = CFSTR("Na \"Ga door\" word je er stap voor stap doorheen geholpen."),
		.introAdmin = CFSTR("Je hebt de naam en het wachtwoord van een beheerder nodig."),
		.buttonContinue = CFSTR("Ga door"),
		.buttonNotNow = CFSTR("Niet nu"),
		.buttonNever = CFSTR("Vraag niet opnieuw"),
		.switchHeader = CFSTR("Zet %1$@ aan"),
		.switchSettings = CFSTR("Ga in Systeeminstellingen naar Privacy en beveiliging, %1$@ en zet \"%2$@\" aan."),
		.switchPreferences = CFSTR("Ga in Systeemvoorkeuren naar Beveiliging en privacy, Privacy, %1$@ en zet \"%2$@\" aan."),
		.switchAdmin = CFSTR("macOS vraagt daarna om de naam en het wachtwoord van een beheerder."),
		.switchCloses = CFSTR("Dit venster sluit na een paar seconden, de agent merkt de schakelaar vanzelf op."),
		.switchStale = CFSTR("Staat de schakelaar al aan, verwijder de agent dan met de knop - en voeg hem weer toe met +. Een schakelaar van een oudere versie van de agent blijft in de lijst aan staan, maar telt niet meer."),
		.buttonSkip = CFSTR("Sla over"),
		.buttonSettings = CFSTR("Open Instellingen"),
		.buttonPreferences = CFSTR("Open Voorkeuren"),
		.addHeader = CFSTR("Sta muis en toetsenbord toe"),
		.addIntro = CFSTR("Bediening op afstand heeft toegang tot je hele Mac nodig. Ga alleen door als je de mensen vertrouwt die deze Mac beheren."),
		.addSteps = CFSTR(
			"1. Klik op + en kies \"%1$@\" onder \"%2$@\".\n"
			"2. Kies \"%3$@\", niet \"%4$@\".\n"
			"3. Lees elk punt en klik op de rode knop \"%5$@\". Die verandert dan in \"%6$@\".\n"
			"4. Klik op \"%7$@\" als je alle punten hebt gehad."),
		.addAdmin = CFSTR("macOS vraagt om de naam en het wachtwoord van een beheerder."),
		.addCloses = CFSTR("Dit venster sluit vanzelf als het klaar is."),
		.buttonClose = CFSTR("Sluit"),
		.paneScreen = CFSTR("Schermopname"),
		.paneInput = CFSTR("Toegankelijkheid"),
	},
	{
		.language = CFSTR("de"),
		.introHeader = CFSTR("Der Fernzugriff benötigt Ihre Erlaubnis"),
		.introBoth = CFSTR("Damit „%1$@“ in einer Fernsitzung diesen Bildschirm zeigen und Maus und Tastatur bedienen kann, ist Ihre Erlaubnis nötig."),
		.introInput = CFSTR("Damit „%1$@“ in einer Fernsitzung Maus und Tastatur bedienen kann, ist Ihre Erlaubnis nötig."),
		.introScreen = CFSTR("Damit „%1$@“ in einer Fernsitzung diesen Bildschirm zeigen kann, ist Ihre Erlaubnis nötig."),
		.introSteps = CFSTR("Nach „Fortfahren“ werden Sie Schritt für Schritt hindurchgeführt."),
		.introAdmin = CFSTR("Sie benötigen den Namen und das Passwort eines Administrators."),
		.buttonContinue = CFSTR("Fortfahren"),
		.buttonNotNow = CFSTR("Später"),
		.buttonNever = CFSTR("Nicht erneut fragen"),
		.switchHeader = CFSTR("„%1$@“ einschalten"),
		.switchSettings = CFSTR("Öffnen Sie in den Systemeinstellungen „Datenschutz & Sicherheit“, dann „%1$@“, und schalten Sie „%2$@“ ein."),
		.switchPreferences = CFSTR("Öffnen Sie in den Systemeinstellungen „Sicherheit“, „Datenschutz“, dann „%1$@“, und schalten Sie „%2$@“ ein."),
		.switchAdmin = CFSTR("macOS fragt danach nach dem Namen und dem Passwort eines Administrators."),
		.switchCloses = CFSTR("Dieses Fenster schließt sich nach einigen Sekunden, der Agent erkennt die Änderung von selbst."),
		.switchStale = CFSTR("Ist der Schalter schon eingeschaltet, entfernen Sie den Agenten mit der Taste „-“ und fügen Sie ihn mit „+“ wieder hinzu. Der Schalter einer älteren Version des Agenten bleibt in der Liste eingeschaltet, gilt aber nicht mehr."),
		.buttonSkip = CFSTR("Überspringen"),
		.buttonSettings = CFSTR("Einstellungen öffnen"),
		.buttonPreferences = CFSTR("Einstellungen öffnen"),
		.addHeader = CFSTR("Maus und Tastatur erlauben"),
		.addIntro = CFSTR("Die Fernsteuerung benötigt Zugriff auf Ihren gesamten Mac. Fahren Sie nur fort, wenn Sie den Personen vertrauen, die ihn betreuen."),
		.addSteps = CFSTR(
			"1. Klicken Sie auf „+“ und wählen Sie „%1$@“ unter „%2$@“.\n"
			"2. Wählen Sie „%3$@“, nicht „%4$@“.\n"
			"3. Lesen Sie jeden Punkt und klicken Sie auf die rote Taste „%5$@“. Sie ändert sich dann in „%6$@“.\n"
			"4. Wenn alle Punkte erledigt sind, klicken Sie auf „%7$@“."),
		.addAdmin = CFSTR("macOS fragt nach dem Namen und dem Passwort eines Administrators."),
		.addCloses = CFSTR("Dieses Fenster schließt sich von selbst, wenn alles erledigt ist."),
		.buttonClose = CFSTR("Schließen"),
		.paneScreen = CFSTR("Bildschirmaufnahme"),
		.paneInput = CFSTR("Bedienungshilfen"),
	},
	{
		.language = CFSTR("fr"),
		.introHeader = CFSTR("Le bureau à distance a besoin de votre autorisation"),
		.introBoth = CFSTR("Pour afficher cet écran et utiliser la souris et le clavier lors d’une session à distance, « %1$@ » a besoin de votre autorisation."),
		.introInput = CFSTR("Pour utiliser la souris et le clavier lors d’une session à distance, « %1$@ » a besoin de votre autorisation."),
		.introScreen = CFSTR("Pour afficher cet écran lors d’une session à distance, « %1$@ » a besoin de votre autorisation."),
		.introSteps = CFSTR("Après « Continuer », vous êtes guidé étape par étape."),
		.introAdmin = CFSTR("Le nom et le mot de passe d’un administrateur sont nécessaires."),
		.buttonContinue = CFSTR("Continuer"),
		.buttonNotNow = CFSTR("Plus tard"),
		.buttonNever = CFSTR("Ne plus demander"),
		.switchHeader = CFSTR("Activer « %1$@ »"),
		.switchSettings = CFSTR("Dans Réglages Système, ouvrez « Confidentialité et sécurité », puis « %1$@ », et activez « %2$@ »."),
		.switchPreferences = CFSTR("Dans Préférences Système, ouvrez « Sécurité et confidentialité », « Confidentialité », puis « %1$@ », et activez « %2$@ »."),
		.switchAdmin = CFSTR("macOS demande ensuite le nom et le mot de passe d’un administrateur."),
		.switchCloses = CFSTR("Cette fenêtre se ferme après quelques secondes, l’agent détecte le changement de lui-même."),
		.switchStale = CFSTR("S’il est déjà activé, supprimez l’agent avec le bouton « - », puis ajoutez-le à nouveau avec « + ». L’autorisation d’une ancienne version de l’agent reste activée dans la liste, mais n’est plus valable."),
		.buttonSkip = CFSTR("Ignorer"),
		.buttonSettings = CFSTR("Ouvrir les réglages"),
		.buttonPreferences = CFSTR("Ouvrir les préférences"),
		.addHeader = CFSTR("Autoriser la souris et le clavier"),
		.addIntro = CFSTR("Le contrôle à distance a besoin d’accéder à l’ensemble de votre Mac. Continuez uniquement si vous faites confiance aux personnes qui en assurent l’assistance."),
		.addSteps = CFSTR(
			"1. Cliquez sur « + » et choisissez « %1$@ » sous « %2$@ ».\n"
			"2. Choisissez « %3$@ », et non « %4$@ ».\n"
			"3. Lisez chaque point et cliquez sur son bouton rouge « %5$@ ». Il devient alors « %6$@ ».\n"
			"4. Une fois tous les points validés, cliquez sur « %7$@ »."),
		.addAdmin = CFSTR("macOS demande le nom et le mot de passe d’un administrateur."),
		.addCloses = CFSTR("Cette fenêtre se ferme d’elle-même une fois l’opération terminée."),
		.buttonClose = CFSTR("Fermer"),
		.paneScreen = CFSTR("Enregistrement de l’écran"),
		.paneInput = CFSTR("Accessibilité"),
	},
	{
		.language = CFSTR("es"),
		.introHeader = CFSTR("El escritorio remoto necesita su permiso"),
		.introBoth = CFSTR("Para mostrar esta pantalla y usar el ratón y el teclado en una sesión remota, “%1$@” necesita su permiso."),
		.introInput = CFSTR("Para usar el ratón y el teclado en una sesión remota, “%1$@” necesita su permiso."),
		.introScreen = CFSTR("Para mostrar esta pantalla en una sesión remota, “%1$@” necesita su permiso."),
		.introSteps = CFSTR("Después de “Continuar”, se le guiará paso a paso."),
		.introAdmin = CFSTR("Necesita el nombre y la contraseña de un administrador."),
		.buttonContinue = CFSTR("Continuar"),
		.buttonNotNow = CFSTR("Ahora no"),
		.buttonNever = CFSTR("No volver a preguntar"),
		.switchHeader = CFSTR("Activar “%1$@”"),
		.switchSettings = CFSTR("En Ajustes del Sistema, abra “Privacidad y seguridad”, después “%1$@”, y active “%2$@”."),
		.switchPreferences = CFSTR("En Preferencias del Sistema, abra “Seguridad y privacidad”, “Privacidad”, después “%1$@”, y active “%2$@”."),
		.switchAdmin = CFSTR("A continuación, macOS pide el nombre y la contraseña de un administrador."),
		.switchCloses = CFSTR("Esta ventana se cierra tras unos segundos, el agente detecta el cambio por sí solo."),
		.switchStale = CFSTR("Si ya está activado, elimine el agente con el botón “-” y vuelva a añadirlo con “+”. El permiso de una versión anterior del agente sigue activado en la lista, pero ya no es válido."),
		.buttonSkip = CFSTR("Omitir"),
		.buttonSettings = CFSTR("Abrir Ajustes"),
		.buttonPreferences = CFSTR("Abrir Preferencias"),
		.addHeader = CFSTR("Permitir el ratón y el teclado"),
		.addIntro = CFSTR("El control remoto necesita acceso a todo su Mac. Continúe solo si confía en las personas que le dan asistencia."),
		.addSteps = CFSTR(
			"1. Haga clic en “+” y elija “%1$@” en “%2$@”.\n"
			"2. Elija “%3$@”, no “%4$@”.\n"
			"3. Lea cada punto y haga clic en su botón rojo “%5$@”. Este cambia entonces a “%6$@”.\n"
			"4. Cuando haya terminado todos los puntos, haga clic en “%7$@”."),
		.addAdmin = CFSTR("macOS pide el nombre y la contraseña de un administrador."),
		.addCloses = CFSTR("Esta ventana se cierra sola al terminar."),
		.buttonClose = CFSTR("Cerrar"),
		.paneScreen = CFSTR("Grabación de pantalla"),
		.paneInput = CFSTR("Accesibilidad"),
	},
};

#endif /* MAC_PERMISSIONS_TEXT_H_ */
