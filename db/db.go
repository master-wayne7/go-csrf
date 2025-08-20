package db

import (
	"errors"

	"github.com/master-wayne7/go-csrf/db/models"
	"github.com/master-wayne7/go-csrf/randomstring"
	"golang.org/x/crypto/bcrypt"
)

var users = map[string]models.User{}
var refreshTokens = map[string]string{}

func InitDB() {
	users = make(map[string]models.User)
	refreshTokens = make(map[string]string)
}

func DeleteUser(uuid string) (models.User, error) {
	user, ok := users[uuid]
	if !ok {
		return models.User{}, errors.New("user not found")
	}
	delete(users, uuid)
	return user, nil
}

func FetchUserByUsername(username string) (user models.User, uuid string, err error) {
	for k, user := range users {
		if user.Username == username {
			return user, k, nil
		}
	}
	return models.User{}, "", errors.New("user not found")
}

func StoreUser(username string, password string, role string) (uuid string, err error) {
	uuid, err = randomstring.GenerateRandomString(32)
	if err != nil {
		return "", err
	}
	u := models.User{}
	for u != users[uuid] {
		uuid, err = randomstring.GenerateRandomString(32)
		if err != nil {
			return "", err
		}
	}
	passwordHash, err := generateBcryptHash(password)
	if err != nil {
		return "", err
	}
	users[uuid] = models.User{
		Username:     username,
		PasswordHash: passwordHash,
		Role:         role,
	}
	return uuid, nil
}

func FetchUserByUUID(uuid string) (user models.User, err error) {
	user, ok := users[uuid]
	if !ok {
		return models.User{}, errors.New("user not found")
	}
	return user, nil
}

func StoreRefreshToken() (jti string, err error) {
	jti, err = randomstring.GenerateRandomString(32)
	if err != nil {
		return "", err
	}
	for refreshTokens[jti] != "" {
		jti, err = randomstring.GenerateRandomString(32)
		if err != nil {
			return "", err
		}
	}
	refreshTokens[jti] = jti
	return jti, nil
}

func DeleteRefreshToken(jti string) {
	delete(refreshTokens, jti)
}

func CheckRefreshToken(jti string) bool {
	return refreshTokens[jti] != ""
}

func LoginUser(username string, password string) (models.User, string, error) {
	user, uuid, err := FetchUserByUsername(username)

	if err != nil {
		return models.User{}, "", err
	}
	ok, err := checkBcryptHash(password, user.PasswordHash)
	if err != nil {
		return models.User{}, "", err
	}
	if !ok {
		return models.User{}, "", errors.New("invalid password")
	}
	return user, uuid, nil
}

func generateBcryptHash(password string) (string, error) {
	hashedPassword, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return "", err
	}
	return string(hashedPassword), nil
}

func checkBcryptHash(password string, hash string) (bool, error) {
	err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(password))
	if err != nil {
		return false, err
	}
	return true, nil
}
