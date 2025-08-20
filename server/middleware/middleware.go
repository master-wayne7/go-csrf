package middleware

import (
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/justinas/alice"
	"github.com/master-wayne7/go-csrf/db"
	"github.com/master-wayne7/go-csrf/server/middleware/myJwt"
	"github.com/master-wayne7/go-csrf/server/templates"
)

func NewHandler() http.Handler {
	return alice.New(
		recoverHandler,
		authHandler,
	).ThenFunc(logicHandler)
}

func recoverHandler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if err := recover(); err != nil {
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func authHandler(next http.Handler) http.Handler {

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/restricted", "/logout", "/deleteUser":
			log.Println("in auth restricted section")
			authCookie, err := r.Cookie("AuthToken")
			if err == http.ErrNoCookie {
				log.Println("no auth cookie")
				nulifyTokenCookie(w, r)
				http.Error(w, http.StatusText(http.StatusUnauthorized), http.StatusUnauthorized)
				return
			} else if err != nil {
				log.Panic("error getting auth cookie")
				nulifyTokenCookie(w, r)
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				return
			}
			refreshCookie, refErr := r.Cookie("RefreshToken")
			if refErr == http.ErrNoCookie {
				log.Println("no refresh cookie")
				nulifyTokenCookie(w, r)
				http.Error(w, http.StatusText(http.StatusUnauthorized), http.StatusUnauthorized)
				return
			} else if refErr != nil {
				log.Panic("error getting refresh cookie")
				nulifyTokenCookie(w, r)
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				return
			}

			csrfToken := grabCsrfFromReq(r)
			if csrfToken == "" {
				log.Println("no csrf token")
				nulifyTokenCookie(w, r)
				http.Error(w, http.StatusText(http.StatusUnauthorized), http.StatusUnauthorized)
				return
			}

			authTokenString, refreshTokenString, csrfSecret, err := myJwt.CheckAndRefreshToken(authCookie.Value, refreshCookie.Value, csrfToken)
			if err != nil {
				if err.Error() == "Unauthorized" {
					log.Println("unauthorized")
					nulifyTokenCookie(w, r)
					http.Error(w, http.StatusText(http.StatusUnauthorized), http.StatusUnauthorized)
					return
				} else {
					log.Panicf("unknown error %+v", err)
					nulifyTokenCookie(w, r)
					http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				}
			}
			log.Println("Successfully checked and refreshed token")
			w.Header().Set("Access-Control-Allow-Origin", "*")
			setAuthAndRefreshCookie(w, authTokenString, refreshTokenString)
			w.Header().Set("X-CSRF-Token", csrfSecret)
		default:

		}
		next.ServeHTTP(w, r)
	})
}

func logicHandler(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/restricted":
		csrfToken := grabCsrfFromReq(r)
		templates.RenderTemplate(w, "restricted", &templates.RestrictedPage{
			BAlertUser: csrfToken != "",
			AlertMsg:   "Hello",
		})
	case "/login":
		switch r.Method {
		case "GET":
			templates.RenderTemplate(w, "login", &templates.LoginPage{
				BAlertUser: false,
				AlertMsg:   "",
			})
		case "POST":
			r.ParseForm()
			log.Println(r.Form)
			_, uuid, err := db.LoginUser(strings.Join(r.Form["username"], ""), strings.Join(r.Form["password"], ""))
			if err != nil {
				http.Error(w, http.StatusText(http.StatusUnauthorized), http.StatusUnauthorized)
			} else {
				authToken, refreshToken, csrfSecret, err := myJwt.CreateNewTokens(uuid, "user")
				if err != nil {
					http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
					return
				}
				setAuthAndRefreshCookie(w, authToken, refreshToken)
				w.Header().Set("X-CSRF-Token", csrfSecret)
			}
		default:
			http.NotFound(w, r)
		}
	case "/register":
		switch r.Method {
		case "GET":
			templates.RenderTemplate(w, "register", &templates.RegisterPage{
				BAlertUser: false,
				AlertMsg:   "",
			})
		case "POST":
			r.ParseForm()
			log.Println(r.Form)
			_, _, err := db.FetchUserByUsername(strings.Join(r.Form["username"], ""))
			if err != nil {
				http.Error(w, http.StatusText(http.StatusUnauthorized), http.StatusUnauthorized)
				return
			} else {
				uuid, err := db.StoreUser(strings.Join(r.Form["username"], ""), strings.Join(r.Form["password"], ""), "user")
				if err != nil {
					http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
					return
				}
				log.Println("uuid:" + uuid)
				authToken, refreshToken, csrfSecret, err := myJwt.CreateNewTokens(uuid, "user")
				if err != nil {
					http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
					return
				}
				setAuthAndRefreshCookie(w, authToken, refreshToken)
				w.Header().Set("X-CSRF-Token", csrfSecret)
				w.WriteHeader(http.StatusOK)
			}
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	case "/logout":
		nulifyTokenCookie(w, r)
		http.Redirect(w, r, "/login", http.StatusSeeOther)
	case "/deleteUser":
		authCookie, err := r.Cookie("AuthToken")
		if err == http.ErrNoCookie {
			nulifyTokenCookie(w, r)
			http.Error(w, http.StatusText(http.StatusUnauthorized), http.StatusUnauthorized)
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		nulifyTokenCookie(w, r)
		uuid, err := myJwt.GrabUUID(authCookie.Value)
		if err != nil {
			http.Error(w, http.StatusText(http.StatusUnauthorized), http.StatusUnauthorized)
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		db.DeleteUser(uuid)
		http.Redirect(w, r, "/login", http.StatusSeeOther)
	default:
		http.NotFound(w, r)
	}
}

func nulifyTokenCookie(w http.ResponseWriter, r *http.Request) {
	cookie := http.Cookie{
		Name:     "AuthToken",
		Value:    "",
		Expires:  time.Now().Add(-time.Hour * 1000),
		HttpOnly: true,
	}
	http.SetCookie(w, &cookie)
	refreshCookie := http.Cookie{
		Name:     "RefreshToken",
		Value:    "",
		Expires:  time.Now().Add(-time.Hour * 1000),
		HttpOnly: true,
	}
	http.SetCookie(w, &refreshCookie)

	RefreshCookie, err := r.Cookie("RefreshToken")
	if err == http.ErrNoCookie {
		return
	} else if err != nil {
		http.Error(w, http.StatusText(http.StatusUnauthorized), http.StatusUnauthorized)
		return
	}
	myJwt.RevokeRefreshToken(RefreshCookie.Value)
}
func setAuthAndRefreshCookie(w http.ResponseWriter, authToken string, refreshToken string) {
	cookie := http.Cookie{
		Name:     "AuthToken",
		Value:    authToken,
		HttpOnly: true,
	}
	http.SetCookie(w, &cookie)
	refreshCookie := http.Cookie{
		Name:     "RefreshToken",
		Value:    refreshToken,
		HttpOnly: true,
	}
	http.SetCookie(w, &refreshCookie)
}

func grabCsrfFromReq(r *http.Request) string {
	csrfToken := r.FormValue("X-CSRF-Token")
	if csrfToken == "" {
		csrfToken = r.Header.Get("X-CSRF-Token")
	}
	return csrfToken
}
