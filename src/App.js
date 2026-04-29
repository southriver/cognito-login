import { useState } from "react";
import { cognitoConfig, completeNewPassword, signIn } from "./cognito";
import "./App.css";

export default function App() {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmNewPassword, setConfirmNewPassword] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [info, setInfo] = useState("");
  const [tokens, setTokens] = useState(null);
  const [passwordChallenge, setPasswordChallenge] = useState(null);

  const configHint = [
    `User pool: ${cognitoConfig.UserPoolId || "missing"}`,
    `Client ID: ${cognitoConfig.ClientId || "missing"}`,
    `Region: ${cognitoConfig.Region || "missing"}`,
  ].join(" | ");

  const handleSignIn = async (event) => {
    event.preventDefault();
    setLoading(true);
    setError("");
    setInfo("");
    setTokens(null);
    try {
      const response = await signIn(username, password);
      setPasswordChallenge(null);
      setTokens(response);
    } catch (err) {
      if (err.code === "NewPasswordRequired") {
        setPasswordChallenge({
          user: err.user,
          userAttrs: err.userAttrs,
          reqAttrs: err.reqAttrs,
        });
        setInfo("A password change is required before this account can sign in.");
        setError("");
      } else {
        const baseMessage = err.message || err.code || "Login failed";
        const isMissingClient = /user pool client .* does not exist/i.test(baseMessage);
        const needsSecretHash =
          /configured with secret but secret_hash was not received/i.test(baseMessage);

        setError(
          isMissingClient
            ? `${baseMessage} Check that the app client exists in the configured Cognito user pool and restart the React dev server after editing .env.`
            : needsSecretHash
              ? `${baseMessage} This React app must use a Cognito app client without a client secret. Create a new app client with no secret in user pool ${cognitoConfig.UserPoolId} and put its client ID in .env.`
              : baseMessage
        );
      }
    } finally {
      setLoading(false);
    }
  };

  const handlePasswordChange = async (event) => {
    event.preventDefault();

    if (newPassword !== confirmNewPassword) {
      setError("New password and confirmation must match.");
      return;
    }

    setLoading(true);
    setError("");
    setInfo("");

    try {
      const response = await completeNewPassword(
        passwordChallenge.user,
        newPassword,
        passwordChallenge.userAttrs,
        passwordChallenge.reqAttrs
      );
      setPasswordChallenge(null);
      setPassword("");
      setNewPassword("");
      setConfirmNewPassword("");
      setTokens(response);
    } catch (err) {
      setError(err.message || err.code || "Password update failed");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="app">
      <h1>Cognito Login</h1>
      <form onSubmit={handleSignIn}>
        <label>
          Username
          <input
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            autoComplete="username"
            required
          />
        </label>
        <label>
          Password
          <input
            type="password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            autoComplete="current-password"
            required
          />
        </label>
        <button type="submit" disabled={loading}>
          {loading ? "Signing in..." : "Sign in"}
        </button>
      </form>

      {passwordChallenge && (
        <form onSubmit={handlePasswordChange} className="challenge-form">
          <h2>Set a new password</h2>
          <p className="hint">
            Cognito returned a `NEW_PASSWORD_REQUIRED` challenge for this user.
          </p>
          <label>
            New password
            <input
              type="password"
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              autoComplete="new-password"
              required
            />
          </label>
          <label>
            Confirm new password
            <input
              type="password"
              value={confirmNewPassword}
              onChange={(e) => setConfirmNewPassword(e.target.value)}
              autoComplete="new-password"
              required
            />
          </label>
          <button type="submit" disabled={loading}>
            {loading ? "Updating password..." : "Update password"}
          </button>
        </form>
      )}

      {info && <div className="info">{info}</div>}
      {error && <div className="error">{error}</div>}
      {process.env.NODE_ENV !== "production" && (
        <p className="hint">Active Cognito config: {configHint}</p>
      )}
      {tokens && (
        <div className="tokens">
          <h3>Signed in</h3>
          <div className="claims">
            <p>
              <strong>sub:</strong> {tokens.idClaims?.sub || "Not present"}
            </p>
            <p>
              <strong>cognito:username:</strong>{" "}
              {tokens.idClaims?.["cognito:username"] || "Not present"}
            </p>
            <p>
              <strong>email:</strong> {tokens.idClaims?.email || "Not present"}
            </p>
          </div>
          <p>
            <strong>ID Token:</strong> {tokens.idToken}
          </p>
          <p>
            <strong>Access Token:</strong> {tokens.accessToken}
          </p>
          <p>
            <strong>Refresh Token:</strong> {tokens.refreshToken}
          </p>
        </div>
      )}
    </div>
  );
}
