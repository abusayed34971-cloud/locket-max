package com.zipforge.locket.drive;

import android.content.Intent;
import com.getcapacitor.*;
import com.getcapacitor.annotation.CapacitorPlugin;
import com.google.android.gms.auth.GoogleAuthUtil;
import com.google.android.gms.auth.api.identity.*;
import com.google.android.gms.common.api.ApiException;
import com.google.android.gms.common.api.Scope;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.concurrent.*;
import org.json.JSONObject;

/** Google authorization and Drive appDataFolder access. The access token never leaves native code and is never stored or logged. */
@CapacitorPlugin(name = "LocketDrive", requestCodes = { LocketDrivePlugin.REQ })
public class LocketDrivePlugin extends Plugin {
    static final int REQ = 9931;
    private static final String API = "https://www.googleapis.com/drive/v3/";
    private final ExecutorService io = Executors.newSingleThreadExecutor();
    private PluginCall pending;

    private interface Job { JSObject run(String token) throws Exception; }
    private static class Expired extends IOException {}

    private AuthorizationRequest request() {
        return AuthorizationRequest.builder()
            .setRequestedScopes(Collections.singletonList(new Scope("https://www.googleapis.com/auth/drive.appdata")))
            .build();
    }

    @PluginMethod
    public void signIn(PluginCall call) {
        if (pending != null) { call.reject("Sign-in is already open", "BUSY"); return; }
        Identity.getAuthorizationClient(getActivity()).authorize(request())
            .addOnSuccessListener(r -> {
                if (!r.hasResolution()) { run(call, r.getAccessToken(), this::about, true); return; }
                try {
                    pending = call;
                    getActivity().startIntentSenderForResult(r.getPendingIntent().getIntentSender(), REQ, null, 0, 0, 0);
                } catch (Exception e) { pending = null; call.reject("Could not open Google sign-in", "AUTH"); }
            })
            .addOnFailureListener(e -> call.reject(authMessage(e), "AUTH"));
    }

    @Override
    protected void handleOnActivityResult(int requestCode, int resultCode, Intent data) {
        super.handleOnActivityResult(requestCode, resultCode, data);
        if (requestCode != REQ || pending == null) return;
        PluginCall call = pending;
        pending = null;
        try {
            AuthorizationResult r = Identity.getAuthorizationClient(getActivity()).getAuthorizationResultFromIntent(data);
            run(call, r.getAccessToken(), this::about, true);
        } catch (ApiException e) {
            if (e.getStatusCode() == 16) call.reject("Sign-in cancelled", "CANCELLED");
            else call.reject(authMessage(e), "AUTH");
        }
    }

    private String authMessage(Exception e) {
        int c = e instanceof ApiException ? ((ApiException) e).getStatusCode() : -1;
        if (c == 7) return "No internet connection";
        if (c == 10) return "Google setup error: check the package name and SHA-1 (code 10)";
        return "Google sign-in failed" + (c >= 0 ? " (code " + c + ")" : "");
    }

    /** Gets a fresh token silently, runs the job, and retries once if the token had expired. */
    private void withToken(PluginCall call, Job job) {
        Identity.getAuthorizationClient(getContext()).authorize(request())
            .addOnSuccessListener(r -> {
                if (r.hasResolution()) call.reject("Please sign in again", "NEEDS_SIGN_IN");
                else run(call, r.getAccessToken(), job, true);
            })
            .addOnFailureListener(e -> call.reject(authMessage(e), "AUTH"));
    }

    private void run(PluginCall call, String token, Job job, boolean retry) {
        io.execute(() -> {
            try {
                if (token == null) throw new IOException("Google did not return access");
                call.resolve(job.run(token));
            } catch (Expired e) {
                try { GoogleAuthUtil.clearToken(getContext(), token); } catch (Exception ignored) {}
                if (retry) withToken(call, job); else call.reject("Please sign in again", "NEEDS_SIGN_IN");
            } catch (UnknownHostException | SocketTimeoutException | ConnectException e) {
                call.reject("No internet connection", "OFFLINE");
            } catch (Exception e) {
                call.reject(e instanceof IOException ? e.getMessage() : "Drive request failed", "DRIVE");
            }
        });
    }

    private HttpURLConnection open(String url, String method, String token) throws IOException {
        HttpURLConnection c = (HttpURLConnection) new URL(url).openConnection();
        c.setRequestMethod(method);
        c.setConnectTimeout(20000);
        c.setReadTimeout(60000);
        c.setRequestProperty("Authorization", "Bearer " + token);
        return c;
    }

    private String read(HttpURLConnection c) throws IOException {
        try {
            int code = c.getResponseCode();
            if (code == 401) throw new Expired();
            if (code >= 300) throw new IOException("Google Drive error " + code);
            if (code == 204) return "";
            try (InputStream in = c.getInputStream()) {
                ByteArrayOutputStream out = new ByteArrayOutputStream();
                byte[] b = new byte[8192];
                for (int n; (n = in.read(b)) > 0; ) out.write(b, 0, n);
                return out.toString("UTF-8");
            }
        } finally { c.disconnect(); }
    }

    private void send(HttpURLConnection c, String type, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        c.setDoOutput(true);
        c.setRequestProperty("Content-Type", type);
        c.setFixedLengthStreamingMode(bytes.length);
        try (OutputStream out = c.getOutputStream()) { out.write(bytes); }
    }

    private JSObject about(String t) throws Exception {
        JSONObject user = new JSONObject(read(open(API + "about?fields=user(emailAddress)", "GET", t))).getJSONObject("user");
        return new JSObject().put("email", user.optString("emailAddress"));
    }

    private static String fileId(PluginCall call) throws IOException {
        String id = call.getString("id", "");
        if (!id.matches("[A-Za-z0-9_-]+")) throw new IOException("Bad file id");
        return id;
    }

    @PluginMethod
    public void list(PluginCall call) {
        withToken(call, t -> new JSObject(read(open(API + "files?spaces=appDataFolder&pageSize=100&orderBy=createdTime%20desc&fields=files(id,name,createdTime)", "GET", t))));
    }

    @PluginMethod
    public void download(PluginCall call) {
        withToken(call, t -> new JSObject().put("data", read(open(API + "files/" + fileId(call) + "?alt=media", "GET", t))));
    }

    /** Creates a new file every time, so an older backup is never overwritten. */
    @PluginMethod
    public void upload(PluginCall call) {
        withToken(call, t -> {
            String name = call.getString("name", ""), data = call.getString("data", "");
            if (!name.matches("locket-(backup|safety)\\.json") || data.isEmpty()) throw new IOException("Bad upload");
            HttpURLConnection start = open("https://www.googleapis.com/upload/drive/v3/files?uploadType=resumable", "POST", t);
            send(start, "application/json; charset=UTF-8", "{\"name\":\"" + name + "\",\"parents\":[\"appDataFolder\"]}");
            int code = start.getResponseCode();
            String location = start.getHeaderField("Location");
            start.disconnect();
            if (code == 401) throw new Expired();
            if (code != 200 || location == null) throw new IOException("Google Drive error " + code);
            HttpURLConnection put = open(location, "PUT", t);
            send(put, "application/json", data);
            return new JSObject(read(put));
        });
    }

    @PluginMethod
    public void remove(PluginCall call) {
        withToken(call, t -> { read(open(API + "files/" + fileId(call), "DELETE", t)); return new JSObject(); });
    }

    @PluginMethod
    public void signOut(PluginCall call) {
        withToken(call, t -> {
            HttpURLConnection c = (HttpURLConnection) new URL("https://oauth2.googleapis.com/revoke").openConnection();
            c.setRequestMethod("POST");
            c.setConnectTimeout(20000);
            send(c, "application/x-www-form-urlencoded", "token=" + URLEncoder.encode(t, "UTF-8"));
            c.getResponseCode();
            c.disconnect();
            try { GoogleAuthUtil.clearToken(getContext(), t); } catch (Exception ignored) {}
            return new JSObject();
        });
    }
}
