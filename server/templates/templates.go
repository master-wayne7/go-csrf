package templates

import (
	"html/template"
	"log"
	"net/http"
)

var templates = template.Must(
	template.ParseFiles(
		"./server/templates/static/login.html",
		"./server/templates/static/register.html",
		"./server/templates/static/restricted.html",
	),
)

type LoginPage struct {
	BAlertUser bool
	AlertMsg   string
}

type RegisterPage struct {
	BAlertUser bool
	AlertMsg   string
}

type RestrictedPage struct {
	BAlertUser bool
	AlertMsg   string
}

func RenderTemplate(w http.ResponseWriter, tmpl string, data interface{}) {
	err := templates.ExecuteTemplate(w, tmpl+".html", data)
	if err != nil {
		log.Println("Error executing template:", err)
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}
