/* Account settings: identity and presentation defaults for the signed-in user.
 *
 * Profile data and presentation preferences are separate server resources. The
 * page keeps one Save action for the Pen layout, but sends each resource to its
 * own endpoint and only applies the browser theme after the preference write
 * succeeds.
 */

import { registerPage, el, api, toast, withBusy, setThemePreference } from "./panel.js";

const THEME_OPTIONS = [
  ["system", "System"],
  ["light", "Light"],
  ["dark", "Dark"],
];
const DENSITY_OPTIONS = [
  ["comfortable", "Comfortable"],
  ["compact", "Compact"],
];
const LANDING_OPTIONS = [
  ["dashboard", "Dashboard"],
  ["sites", "Sites"],
  ["events", "Events"],
];

function card(title, subtitle, ...body) {
  return el("div", { class: "card mb-3" },
    el("div", { class: "card-header d-block" },
      el("h3", { class: "card-title mb-0", text: title }),
      subtitle ? el("p", { class: "text-secondary mb-0 small", text: subtitle }) : null),
    el("div", { class: "card-body" }, body));
}

function field(label, control, hint = "") {
  return el("div", { class: "mb-3" },
    el("label", { class: "form-label", for: control.id, text: label }),
    control,
    hint ? el("div", { class: "form-hint", text: hint }) : null);
}

function error(message) {
  return el("div", { class: "alert alert-danger mb-0", role: "alert", text: message });
}

function optionList(options, current, emptyLabel = "Select an option") {
  return [
    !current ? el("option", { value: "", selected: true, text: emptyLabel }) : null,
    ...options.map(([value, label]) => el("option", { value, selected: value === current, text: label })),
  ];
}

registerPage("account", async (ctx) => {
  ctx.header({
    icon: "users",
    title: "Account settings",
    subtitle: "Profile and operator preferences for the signed-in account. Security credentials live on the Security page.",
    breadcrumb: [["/dashboard", "Dashboard"], [null, "Account settings"]],
  });

  const profileMount = el("div", { class: "col-md-6" });
  const preferencesMount = el("div", { class: "col-md-6" });
  const columns = el("div", { class: "row g-3" }, profileMount, preferencesMount);
  ctx.mount.append(columns);

  function renderAccount(profile, preferences) {
    let savedProfile = { ...profile };
    let savedPreferences = { ...preferences };
    const firstName = el("input", {
      id: "acct-first-name", class: "form-control", type: "text",
      autocomplete: "given-name", value: profile.first_name || "",
    });
    const lastName = el("input", {
      id: "acct-last-name", class: "form-control", type: "text",
      autocomplete: "family-name", value: profile.last_name || "",
    });
    const email = el("input", {
      id: "acct-email", class: "form-control", type: "email",
      autocomplete: "email", value: profile.email || "",
    });
    const username = el("input", {
      id: "acct-username", class: "form-control", type: "text",
      autocomplete: "username", value: profile.username || "", readonly: true, disabled: true,
    });
    const timezone = el("input", {
      id: "acct-timezone", class: "form-control", type: "text",
      autocomplete: "off", value: preferences.timezone || "", placeholder: "IANA timezone",
    });
    const density = el("select", { id: "acct-density", class: "form-select" },
      optionList(DENSITY_OPTIONS, preferences.event_density));
    const landing = el("select", { id: "acct-landing", class: "form-select" },
      optionList(LANDING_OPTIONS, preferences.default_landing));
    const theme = el("select", { id: "acct-theme", class: "form-select" },
      optionList(THEME_OPTIONS, preferences.theme));
    const feedback = el("div", { class: "mt-3", "aria-live": "polite" });
    const save = el("button", { class: "btn btn-primary", type: "button", icon: "device-floppy", text: "Save changes" });
    const reset = el("button", { class: "btn btn-outline-secondary", type: "button", text: "Reset" });

    reset.addEventListener("click", () => {
      firstName.value = savedProfile.first_name || "";
      lastName.value = savedProfile.last_name || "";
      email.value = savedProfile.email || "";
      timezone.value = savedPreferences.timezone || "";
      density.value = savedPreferences.event_density || "";
      landing.value = savedPreferences.default_landing || "";
      theme.value = savedPreferences.theme || "";
      feedback.replaceChildren();
    });

    save.addEventListener("click", async () => {
      feedback.replaceChildren();
      const profileBody = {
        first_name: firstName.value.trim(),
        last_name: lastName.value.trim(),
        email: email.value.trim(),
      };
      const preferenceBody = {
        theme: theme.value,
        timezone: timezone.value.trim(),
        event_density: density.value,
        default_landing: landing.value,
      };
      if (!profileBody.email) {
        feedback.replaceChildren(error("An email address is required."));
        email.focus();
        return;
      }
      if (!preferenceBody.theme || !preferenceBody.timezone || !preferenceBody.event_density || !preferenceBody.default_landing) {
        feedback.replaceChildren(error("Complete all preference fields before saving."));
        return;
      }
      let profileSaved = false;
      try {
        await withBusy(save, async () => {
          const profileResponse = await api("/api/auth/profile", {
            method: "PUT", body: profileBody, signal: ctx.signal,
          });
          if (ctx.signal.aborted) return;
          profileSaved = true;
          const responseProfile = profileResponse.user || {};
          savedProfile = { ...savedProfile, ...responseProfile };
          const savedPreferencesResponse = await api("/api/auth/preferences", {
            method: "PUT", body: preferenceBody, signal: ctx.signal,
          });
          if (ctx.signal.aborted) return;
          savedPreferences = { ...savedPreferences, ...savedPreferencesResponse };
          firstName.value = savedProfile.first_name ?? profileBody.first_name;
          lastName.value = savedProfile.last_name ?? profileBody.last_name;
          email.value = savedProfile.email ?? profileBody.email;
          timezone.value = savedPreferences.timezone ?? preferenceBody.timezone;
          density.value = savedPreferences.event_density ?? preferenceBody.event_density;
          landing.value = savedPreferences.default_landing ?? preferenceBody.default_landing;
          theme.value = savedPreferences.theme ?? preferenceBody.theme;
          setThemePreference(theme.value);
          toast("Account settings saved.");
        });
      } catch (failed) {
        if (!ctx.signal.aborted) feedback.replaceChildren(error(profileSaved
          ? `Profile saved. Preferences were not saved: ${failed.message}` : failed.message));
      }
    });

    profileMount.replaceChildren(card(
      "Profile",
      "Signed-in administrator identity",
      field("Username", username, "Usernames are managed by an administrator."),
      el("div", { class: "form-label", text: "Display name" }),
      el("div", { class: "row g-2" },
        el("div", { class: "col-md-6" }, field("First name", firstName)),
        el("div", { class: "col-md-6" }, field("Last name", lastName))),
      field("Email", email),
    ));

    preferencesMount.replaceChildren(card(
      "Preferences",
      "Presentation defaults for this account",
      field("Timezone", timezone, "Use an IANA timezone name."),
      field("Event density", density),
      field("Default landing", landing),
      field("Theme", theme, "System follows the device appearance setting."),
      el("div", { class: "wpfy-state-actions mt-3" }, reset, save),
      feedback,
    ));
  }

  const [profileResult, preferencesResult] = await Promise.allSettled([
    api("/api/auth/me", { signal: ctx.signal }),
    api("/api/auth/preferences", { signal: ctx.signal }),
  ]);
  if (ctx.signal.aborted) return;

  if (profileResult.status === "rejected") {
    profileMount.replaceChildren(card("Profile", "Signed-in administrator identity",
      error(`Unable to load your profile: ${profileResult.reason.message}`)));
  }
  if (preferencesResult.status === "rejected") {
    preferencesMount.replaceChildren(card("Preferences", "Presentation defaults for this account",
      error(`Unable to load your preferences: ${preferencesResult.reason.message}`)));
  }
  if (profileResult.status === "fulfilled" && preferencesResult.status === "fulfilled") {
    const preferences = preferencesResult.value || {};
    setThemePreference(preferences.theme || "system");
    renderAccount(profileResult.value || {}, preferences);
  }
});
