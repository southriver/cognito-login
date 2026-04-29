import { CognitoUserPool, CognitoUser, AuthenticationDetails } from "amazon-cognito-identity-js";

export const cognitoConfig = {
  UserPoolId: process.env.REACT_APP_COGNITO_USER_POOL_ID,
  ClientId: process.env.REACT_APP_COGNITO_CLIENT_ID,
  Region: process.env.REACT_APP_COGNITO_REGION,
};

const userPool = new CognitoUserPool({
  UserPoolId: cognitoConfig.UserPoolId,
  ClientId: cognitoConfig.ClientId,
});

function decodeJwtClaims(token) {
  const payload = token.split(".")[1];

  if (!payload) {
    return {};
  }

  const normalized = payload.replace(/-/g, "+").replace(/_/g, "/");
  const padded = normalized.padEnd(normalized.length + ((4 - (normalized.length % 4)) % 4), "=");

  return JSON.parse(atob(padded));
}

function mapAuthResult(result) {
  const idToken = result.getIdToken().getJwtToken();
  const accessToken = result.getAccessToken().getJwtToken();
  const refreshToken = result.getRefreshToken().getToken();
  const idClaims = decodeJwtClaims(idToken);
  const accessClaims = decodeJwtClaims(accessToken);

  return {
    idToken,
    accessToken,
    refreshToken,
    idClaims,
    accessClaims,
  };
}

export function signIn(username, password) {
  return new Promise((resolve, reject) => {
    const authDetails = new AuthenticationDetails({ Username: username, Password: password });
    const user = new CognitoUser({ Username: username, Pool: userPool });

    user.authenticateUser(authDetails, {
      onSuccess: (result) => resolve(mapAuthResult(result)),
      onFailure: reject,
      newPasswordRequired: (userAttrs, reqAttrs) =>
        reject({ code: "NewPasswordRequired", user, userAttrs, reqAttrs }),
    });
  });
}

export function completeNewPassword(
  user,
  newPassword,
  userAttrs = {},
  requiredAttrs = []
) {
  return new Promise((resolve, reject) => {
    const challengeAttrs = {};

    requiredAttrs.forEach((attrName) => {
      const normalizedName = attrName.replace(/^userAttributes\./, "");
      const value = userAttrs[normalizedName];

      if (value == null || value === "") {
        challengeAttrs[normalizedName] = "";
      }
    });

    user.completeNewPasswordChallenge(newPassword, challengeAttrs, {
      onSuccess: (result) => resolve(mapAuthResult(result)),
      onFailure: reject,
    });
  });
}
