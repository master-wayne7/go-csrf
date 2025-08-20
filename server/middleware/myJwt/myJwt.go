package myJwt

import (
	"crypto/rsa"
	"errors"
	"log"
	"os"
	"time"

	"github.com/dgrijalva/jwt-go"
	"github.com/master-wayne7/go-csrf/db"
	"github.com/master-wayne7/go-csrf/db/models"
)

const (
	privKeyPath = "keys/private.pem"
	pubKeyPath  = "keys/public.pem"
)

var (
	privKey *rsa.PrivateKey
	pubKey  *rsa.PublicKey
)

func InitJwt() error {
	priv, err := os.ReadFile(privKeyPath)
	if err != nil {
		return err
	}
	pub, err := os.ReadFile(pubKeyPath)
	if err != nil {
		return err
	}
	privKey, err = jwt.ParseRSAPrivateKeyFromPEM(priv)
	if err != nil {
		return err
	}
	pubKey, err = jwt.ParseRSAPublicKeyFromPEM(pub)
	if err != nil {
		return err
	}

	return nil
}

func CreateNewTokens(uuid string, role string) (authToken string, refreshToken string, csrfSecret string, err error) {
	csrfSecret, err = models.GenerateCSRFSecret()
	if err != nil {
		return
	}
	refreshToken, err = createRefreshTokenString(uuid, role, csrfSecret)
	if err != nil {
		return
	}
	authToken, err = createAuthTokenString(uuid, role, csrfSecret)
	if err != nil {
		return
	}
	return
}

func CheckAndRefreshToken(oldAuthToken string, oldRefreshToken string, oldCsrfToken string) (newAuthToken string, newRefreshToken string, newCsrfToken string, err error) {
	if oldAuthToken == "" || oldRefreshToken == "" || oldCsrfToken == "" {
		err = errors.New("Unauthorized")
		return
	}

	authToken, err := jwt.ParseWithClaims(oldAuthToken, &models.TokenClaims{}, func(token *jwt.Token) (interface{}, error) {
		return pubKey, nil
	})
	authTokenClaims, ok := authToken.Claims.(*models.TokenClaims)
	if !ok {
		err = errors.New("Unauthorized")
		return
	}
	if authTokenClaims.Csrf != oldCsrfToken {
		err = errors.New("Unauthorized")
		return
	}
	if authToken.Valid {
		newCsrfToken = authTokenClaims.Csrf
		newRefreshToken, err = updateRefreshTokenExpiry(oldRefreshToken)
		newAuthToken = oldAuthToken
		return
	} else if v, ok := err.(*jwt.ValidationError); ok {
		log.Println(v.Errors)
		if v.Errors&jwt.ValidationErrorExpired != 0 {
			newAuthToken, newCsrfToken, err = updateAuthTokenString(oldRefreshToken, oldAuthToken)
			if err != nil {
				return
			}
			newRefreshToken, err = updateRefreshTokenExpiry(oldRefreshToken)
			if err != nil {
				return
			}

			newRefreshToken, err = updateRefreshtokenCsrf(newRefreshToken, newCsrfToken)
			if err != nil {
				return
			}

		} else {
			log.Println("error in auth token")
			err = errors.New("error in auth token")
			return
		}
	} else {
		log.Println("error in auth token")
		err = errors.New("error in auth token")
	}
	return

}

func createAuthTokenString(uuid string, role string, csrfSecret string) (authTokenString string, err error) {
	authTokenExpiration := time.Now().Add(models.AuthTokenValidTime).Unix()
	authTokenClaims := models.TokenClaims{
		StandardClaims: jwt.StandardClaims{
			ExpiresAt: authTokenExpiration,
			Subject:   uuid,
		},
		Role: role,
		Csrf: csrfSecret,
	}
	authToken := jwt.NewWithClaims(jwt.SigningMethodRS256, authTokenClaims)
	authTokenString, err = authToken.SignedString(privKey)
	return
}

func createRefreshTokenString(uuid string, role string, csrfSecret string) (refreshTokenString string, err error) {
	refreshTokenExpiration := time.Now().Add(models.RefreshTokenValidTime).Unix()
	refreshJti, err := db.StoreRefreshToken()
	if err != nil {
		return
	}
	refreshTokenClaims := models.TokenClaims{
		StandardClaims: jwt.StandardClaims{
			Id:        refreshJti,
			ExpiresAt: refreshTokenExpiration,
			Subject:   uuid,
		},
		Role: role,
		Csrf: csrfSecret,
	}
	refreshToken := jwt.NewWithClaims(jwt.SigningMethodRS256, refreshTokenClaims)
	refreshTokenString, err = refreshToken.SignedString(privKey)
	return
}

func updateRefreshTokenExpiry(oldRefreshToken string) (newRefreshToken string, err error) {
	refreshToken, err := jwt.ParseWithClaims(oldRefreshToken, &models.TokenClaims{}, func(token *jwt.Token) (interface{}, error) {
		return pubKey, nil
	})
	refreshTokenClaims, ok := refreshToken.Claims.(*models.TokenClaims)
	if !ok {
		return
	}
	refreshTokenClaims.StandardClaims.ExpiresAt = time.Now().Add(models.RefreshTokenValidTime).Unix()
	refreshToken = jwt.NewWithClaims(jwt.SigningMethodRS256, refreshTokenClaims)
	newRefreshToken, err = refreshToken.SignedString(privKey)
	return
}

func updateAuthTokenString(refreshTokenString string, oldAuthToken string) (newAuthToken string, newCsrfToken string, err error) {
	refreshToken, err := jwt.ParseWithClaims(refreshTokenString, &models.TokenClaims{}, func(token *jwt.Token) (interface{}, error) {
		return pubKey, nil
	})
	if err != nil {
		return
	}
	refreshTokenClaims, ok := refreshToken.Claims.(*models.TokenClaims)
	if !ok {
		return
	}
	if db.CheckRefreshToken(refreshTokenClaims.Id) {
		if refreshToken.Valid {
			authToken, _ := jwt.ParseWithClaims(oldAuthToken, &models.TokenClaims{}, func(token *jwt.Token) (interface{}, error) {
				return pubKey, nil
			})

			authTokenClaims, ok := authToken.Claims.(*models.TokenClaims)
			if !ok {
				return
			}
			newCsrfToken, err = models.GenerateCSRFSecret()
			if err != nil {
				return
			}
			newAuthToken, err = createAuthTokenString(authTokenClaims.Subject, authTokenClaims.Role, newCsrfToken)
			if err != nil {
				return
			}
			return
		} else {
			db.DeleteRefreshToken(refreshTokenClaims.Id)
			err = errors.New("Unauthorized")
			return
		}
	}
	err = errors.New("Unauthorized")
	return

}

func RevokeRefreshToken(refreshTokenString string) error {
	refreshToken, err := jwt.ParseWithClaims(refreshTokenString, &models.TokenClaims{}, func(token *jwt.Token) (interface{}, error) {
		return pubKey, nil
	})
	if err != nil {
		return err
	}
	refreshTokenClaims, ok := refreshToken.Claims.(*models.TokenClaims)
	if !ok {
		return errors.New("Unauthorized")
	}
	db.DeleteRefreshToken(refreshTokenClaims.Id)
	return nil
}

func updateRefreshtokenCsrf(refreshTokenString string, csrfSecret string) (newRefreshToken string, err error) {
	refreshToken, err := jwt.ParseWithClaims(refreshTokenString, &models.TokenClaims{}, func(token *jwt.Token) (interface{}, error) {
		return pubKey, nil
	})
	if err != nil {
		return
	}
	refreshTokenClaims, ok := refreshToken.Claims.(*models.TokenClaims)
	if !ok {
		return
	}
	refreshTokenClaims.Csrf = csrfSecret
	refreshToken = jwt.NewWithClaims(jwt.SigningMethodRS256, refreshTokenClaims)
	newRefreshToken, err = refreshToken.SignedString(privKey)
	return
}

func GrabUUID(authTokenString string) (string, error) {
	authToken, err := jwt.ParseWithClaims(authTokenString, &models.TokenClaims{}, func(token *jwt.Token) (interface{}, error) {
		return pubKey, nil
	})
	if err != nil {
		return "", err
	}
	authTokenClaims, ok := authToken.Claims.(*models.TokenClaims)
	if !ok {
		return "", errors.New("Unauthorized")
	}
	return authTokenClaims.Subject, nil
}
