package xhttp

import (
	"encoding/json"
	"net/http"
	"reflect"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// OpenAPIDoc represents an OpenAPI 3.0.3 document generated from registered Go structs.
type OpenAPIDoc struct {
	OpenAPI    string                       `json:"openapi" yaml:"openapi"`
	Info       OpenAPIInfo                  `json:"info" yaml:"info"`
	Paths      map[string]map[string]any    `json:"paths" yaml:"paths"`
	Components map[string]map[string]any    `json:"components,omitempty" yaml:"components,omitempty"`
}

// OpenAPIInfo holds OpenAPI info metadata.
type OpenAPIInfo struct {
	Title   string `json:"title" yaml:"title"`
	Version string `json:"version" yaml:"version"`
}

// ExportOpenAPI builds a deterministic OpenAPI 3.0.3 document from registered routes.
func (r *Registry) ExportOpenAPI() OpenAPIDoc {
	r.mu.RLock()
	routes := append([]routeEntry(nil), r.routes...)
	r.mu.RUnlock()

	sort.Slice(routes, func(i, j int) bool {
		if routes[i].spec.Path != routes[j].spec.Path {
			return routes[i].spec.Path < routes[j].spec.Path
		}
		return routes[i].spec.Method < routes[j].spec.Method
	})

	schemas := make(map[string]any)
	paths := make(map[string]map[string]any)

	for _, entry := range routes {
		methodLower := strings.ToLower(entry.spec.Method)
		if paths[entry.spec.Path] == nil {
			paths[entry.spec.Path] = make(map[string]any)
		}

		op := map[string]any{
			"summary": entry.spec.Summary,
		}
		if entry.spec.Description != "" {
			op["description"] = entry.spec.Description
		}
		if len(entry.spec.Tags) > 0 {
			op["tags"] = entry.spec.Tags
		}
		if entry.spec.Permission != "" {
			op["x-permission"] = entry.spec.Permission
		}

		if params := extractQueryParams(entry.reqType, entry.spec.Method); len(params) > 0 {
			op["parameters"] = params
		}
		if entry.spec.Method != http.MethodGet && entry.spec.Method != http.MethodDelete && entry.spec.Method != http.MethodHead {
			if bodySchema := schemaForType(entry.reqType, schemas); bodySchema != nil {
				op["requestBody"] = map[string]any{
					"required": true,
					"content": map[string]any{
						"application/json": map[string]any{
							"schema": bodySchema,
						},
					},
				}
			}
		}

		dataSchema := schemaForType(entry.respType, schemas)
		envProps := map[string]any{
			"code":       map[string]any{"type": "integer", "example": 0},
			"message":    map[string]any{"type": "string", "example": "ok"},
			"request_id": map[string]any{"type": "string"},
		}
		if dataSchema != nil {
			envProps["data"] = dataSchema
		}
		op["responses"] = map[string]any{
			"200": map[string]any{
				"description": "OK",
				"content": map[string]any{
					"application/json": map[string]any{
						"schema": map[string]any{
							"type":       "object",
							"properties": envProps,
							"required":   []string{"code", "message"},
						},
					},
				},
			},
		}
		paths[entry.spec.Path][methodLower] = op
	}

	doc := OpenAPIDoc{
		OpenAPI: "3.0.3",
		Info: OpenAPIInfo{
			Title:   r.title,
			Version: r.version,
		},
		Paths: paths,
	}
	if len(schemas) > 0 {
		doc.Components = map[string]map[string]any{
			"schemas": schemas,
		}
	}
	return doc
}

// ExportOpenAPIYAML marshals the OpenAPI 3.0.3 document as YAML.
func (r *Registry) ExportOpenAPIYAML() ([]byte, error) {
	return yaml.Marshal(r.ExportOpenAPI())
}

// ExportOpenAPIJSON marshals the OpenAPI 3.0.3 document as indented JSON.
func (r *Registry) ExportOpenAPIJSON() ([]byte, error) {
	return json.MarshalIndent(r.ExportOpenAPI(), "", "  ")
}

func extractQueryParams(t reflect.Type, method string) []map[string]any {
	t = derefType(t)
	if t == nil || t.Kind() != reflect.Struct {
		return nil
	}
	var params []map[string]any
	for i := 0; i < t.NumField(); i++ {
		sf := t.Field(i)
		if !sf.IsExported() {
			continue
		}
		if derefType(sf.Type).Kind() == reflect.Struct {
			params = append(params, extractQueryParams(sf.Type, method)...)
			continue
		}
		name := sf.Tag.Get("query")
		if name == "" && (method == http.MethodGet || method == http.MethodDelete) {
			name = strings.Split(sf.Tag.Get("json"), ",")[0]
		}
		if name == "" || name == "-" {
			continue
		}
		p := map[string]any{
			"name":   name,
			"in":     "query",
			"schema": primitiveSchema(derefType(sf.Type)),
		}
		if doc := sf.Tag.Get("doc"); doc != "" {
			p["description"] = doc
		}
		if strings.Contains(sf.Tag.Get("validate"), "required") {
			p["required"] = true
		}
		params = append(params, p)
	}
	return params
}

func schemaForType(t reflect.Type, schemas map[string]any) map[string]any {
	t = derefType(t)
	if t == nil {
		return nil
	}
	switch t.Kind() {
	case reflect.Struct:
		if t.NumField() == 0 {
			return nil
		}
		name := t.Name()
		if name != "" {
			if _, exists := schemas[name]; !exists {
				schemas[name] = map[string]any{} // placeholder to break cycles
				schemas[name] = structSchema(t, schemas)
			}
			return map[string]any{"$ref": "#/components/schemas/" + name}
		}
		return structSchema(t, schemas)
	case reflect.Slice, reflect.Array:
		elem := schemaForType(t.Elem(), schemas)
		if elem == nil {
			elem = map[string]any{"type": "object"}
		}
		return map[string]any{
			"type":  "array",
			"items": elem,
		}
	case reflect.Map:
		valSchema := schemaForType(t.Elem(), schemas)
		if valSchema == nil {
			valSchema = map[string]any{"type": "string"}
		}
		return map[string]any{
			"type":                 "object",
			"additionalProperties": valSchema,
		}
	default:
		return primitiveSchema(t)
	}
}

func structSchema(t reflect.Type, schemas map[string]any) map[string]any {
	props := make(map[string]any)
	var required []string

	for i := 0; i < t.NumField(); i++ {
		sf := t.Field(i)
		if !sf.IsExported() {
			continue
		}
		jsonTag := sf.Tag.Get("json")
		parts := strings.Split(jsonTag, ",")
		fieldName := parts[0]
		if fieldName == "-" {
			continue
		}
		if fieldName == "" {
			fieldName = sf.Name
		}
		prop := schemaForType(sf.Type, schemas)
		if prop == nil {
			prop = map[string]any{"type": "object"}
		}
		if doc := sf.Tag.Get("doc"); doc != "" {
			prop["description"] = doc
		}
		props[fieldName] = prop
		if strings.Contains(sf.Tag.Get("validate"), "required") {
			required = append(required, fieldName)
		}
	}

	out := map[string]any{
		"type":       "object",
		"properties": props,
	}
	if len(required) > 0 {
		out["required"] = required
	}
	return out
}

func primitiveSchema(t reflect.Type) map[string]any {
	switch t.Kind() {
	case reflect.String:
		return map[string]any{"type": "string"}
	case reflect.Bool:
		return map[string]any{"type": "boolean"}
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return map[string]any{"type": "integer"}
	case reflect.Float32, reflect.Float64:
		return map[string]any{"type": "number"}
	default:
		return map[string]any{"type": "object"}
	}
}

func derefType(t reflect.Type) reflect.Type {
	for t != nil && t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	return t
}
