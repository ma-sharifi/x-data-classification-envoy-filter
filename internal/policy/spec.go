package policy

import (
	"cmp"
	"fmt"
	"maps"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

var (
	methods           = []string{"get", "put", "post", "delete", "options", "head", "patch", "trace"}
	templateParameter = regexp.MustCompile(`\{([^}]+)\}`)
	serverOrigin      = regexp.MustCompile(`^(?:[^/]*//)?[^/]*`)
)

// Spec is an OpenAPI 3 document, reduced to what the filter needs.
type Spec struct {
	// Problems lists invalid annotations. The fields they sit on are fully masked.
	Problems   []string
	basePaths  []*regexp.Regexp
	operations []*Operation
}

// Operation is one method on one path template.
type Operation struct {
	ID       string
	Method   string
	Template string

	pathNames  []string
	pattern    *regexp.Regexp
	parameters map[string][]definition // by location, such as query:limit
	request    content
	responses  map[string]response // by status, such as 200, 2XX or default
}

type response struct {
	headers map[string][]definition // by location
	content content
}

// content holds the schema per media type or media range.
type content map[string][]definition

// schema is one Schema Object. Schemas can refer to each other in cycles.
type schema struct {
	masking    *masking
	parts      []definition // allOf, anyOf, oneOf, then, else and the target of a $ref
	properties map[string]*schema
	items      []*schema
}

// definition is one schema that describes a value.
type definition struct {
	location string // name used by the safe list, such as Customer; empty in parts that share the owner's
	schema   *schema
}

// LoadSpec reads an OpenAPI 3 document in YAML or JSON.
func LoadSpec(file string) (*Spec, error) {
	raw, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	var document any
	if err := yaml.Unmarshal(raw, &document); err != nil {
		return nil, err
	}
	root := object(document)
	if !strings.HasPrefix(text(root["openapi"]), "3.") {
		return nil, fmt.Errorf("%s is not an OpenAPI 3 document", file)
	}
	r := reader{root: root, schemas: map[string]*schema{}}
	spec := r.spec()
	if r.err != nil {
		return nil, fmt.Errorf("%s: %w", file, r.err)
	}
	return spec, nil
}

// Match finds the operation for a call and the raw values its path template captured. The path comes
// without the query string and still percent-encoded.
func (s *Spec) Match(method, path string) (*Operation, map[string]string) {
	for _, basePath := range s.basePaths {
		base := basePath.FindString(path)
		if base == "" && !basePath.MatchString(path) {
			continue
		}
		for _, operation := range s.operations {
			if operation.Method != method {
				continue
			}
			if groups := operation.pattern.FindStringSubmatch(path[len(base):]); groups != nil {
				values := map[string]string{}
				for i, name := range operation.pathNames {
					values[name] = groups[i+1]
				}
				return operation, values
			}
		}
	}
	return nil, nil
}

func (o *Operation) response(status string) response {
	for _, key := range []string{status, status[:1] + "XX", "default"} {
		if found, ok := o.responses[key]; ok {
			return found
		}
	}
	return response{}
}

func (c content) definitions(contentType string) []definition {
	mediaType := baseType(contentType)
	major, _, _ := strings.Cut(mediaType, "/")
	for _, key := range []string{mediaType, major + "/*", "*/*"} {
		if found, ok := c[key]; ok {
			return found
		}
	}
	return nil
}

// expand adds everything the definitions refer to or are composed of.
func expand(definitions []definition) []definition {
	var result []definition
	seen := map[*schema]bool{}
	var add func(definition)
	add = func(d definition) {
		if seen[d.schema] {
			return
		}
		seen[d.schema] = true
		result = append(result, d)
		for _, part := range d.schema.parts {
			add(definition{cmp.Or(part.location, d.location), part.schema})
		}
	}
	for _, d := range definitions {
		add(d)
	}
	return result
}

func itemsOf(arrays []definition) []definition {
	var items []definition
	for _, array := range arrays {
		for _, item := range array.schema.items {
			items = append(items, definition{array.location, item})
		}
	}
	return expand(items)
}

// propertyOf is empty when no schema declares the property.
func propertyOf(owners []definition, name string) []definition {
	var declared []definition
	for _, owner := range owners {
		if property, ok := owner.schema.properties[name]; ok {
			declared = append(declared, definition{owner.location + "." + name, property})
		}
	}
	return declared
}

// reader turns the document into a Spec. The first broken reference ends up in err.
type reader struct {
	root     map[string]any
	schemas  map[string]*schema // by JSON pointer
	problems []string
	err      error
}

func (r *reader) spec() *Spec {
	spec := &Spec{}
	for _, server := range list(r.root["servers"]) {
		path := serverOrigin.ReplaceAllString(text(object(server)["url"]), "")
		pattern, _ := templatePattern(strings.TrimRight(path, "/"))
		spec.basePaths = append(spec.basePaths, regexp.MustCompile("^"+pattern))
	}
	if len(spec.basePaths) == 0 {
		spec.basePaths = []*regexp.Regexp{regexp.MustCompile("^")}
	}

	// Reading in a fixed order keeps the result and the problems the same on every start.
	components := object(object(r.root["components"])["schemas"])
	for _, name := range slices.Sorted(maps.Keys(components)) {
		r.schema("/components/schemas/"+escape(name), components[name])
	}
	paths := object(r.root["paths"])
	for _, template := range slices.Sorted(maps.Keys(paths)) {
		pointer, item := r.deref("/paths/"+escape(template), paths[template])
		for _, method := range methods {
			if node, ok := item[method]; ok {
				spec.operations = append(spec.operations,
					r.operation(template, method, pointer, item, object(node)))
			}
		}
	}
	// The most concrete template wins, so /customers/me is tried before /customers/{id}.
	slices.SortStableFunc(spec.operations, func(a, b *Operation) int {
		return cmp.Compare(len(a.pathNames), len(b.pathNames))
	})
	spec.Problems = r.problems
	return spec
}

func (r *reader) operation(template, method, itemPointer string, item, node map[string]any) *Operation {
	pointer := itemPointer + "/" + method
	pattern, names := templatePattern(template)
	o := &Operation{
		ID:         text(node["operationId"]),
		Method:     strings.ToUpper(method),
		Template:   template,
		pathNames:  names,
		pattern:    regexp.MustCompile("^" + pattern + "$"),
		parameters: map[string][]definition{},
		responses:  map[string]response{},
	}
	if o.ID == "" {
		o.ID = o.Method + " " + template
	}
	// The operation's own parameters come last, because they override those of the path.
	r.parameters(o, itemPointer, item)
	r.parameters(o, pointer, node)

	bodyPointer, body := r.deref(pointer+"/requestBody", node["requestBody"])
	o.request = r.content(bodyPointer, body, o.ID+".request")
	for status, value := range object(node["responses"]) {
		responsePointer, declared := r.deref(pointer+"/responses/"+escape(status), value)
		headers := map[string][]definition{}
		for name, header := range object(declared["headers"]) {
			location := "header:" + strings.ToLower(name)
			headerPointer, target := r.deref(responsePointer+"/headers/"+escape(name), header)
			headers[location] = r.parameter(location, headerPointer, target)
		}
		o.responses[status] = response{headers, r.content(responsePointer, declared, o.ID+".response")}
	}
	return o
}

func (r *reader) parameters(o *Operation, pointer string, owner map[string]any) {
	for i, value := range list(owner["parameters"]) {
		at, parameter := r.deref(pointer+"/parameters/"+strconv.Itoa(i), value)
		in, name := text(parameter["in"]), text(parameter["name"])
		if in == "header" {
			name = strings.ToLower(name)
		}
		o.parameters[in+":"+name] = r.parameter(in+":"+name, at, parameter)
	}
}

// parameter also accepts a classification next to the schema. A list-valued parameter arrives as one
// string, so a classification on its items covers all of it.
func (r *reader) parameter(location, pointer string, node map[string]any) []definition {
	own := expand([]definition{
		{location, r.schema(pointer, map[string]any{extension: node[extension]})},
		{location, r.schema(pointer+"/schema", node["schema"])},
	})
	return append(own, itemsOf(own)...)
}

func (r *reader) content(pointer string, owner map[string]any, location string) content {
	result := content{}
	for mediaType, value := range object(owner["content"]) {
		at := pointer + "/content/" + escape(mediaType) + "/schema"
		result[baseType(mediaType)] = expand([]definition{{location, r.schema(at, object(value)["schema"])}})
	}
	return result
}

func (r *reader) schema(pointer string, value any) *schema {
	if known, ok := r.schemas[pointer]; ok {
		return known
	}
	s := &schema{properties: map[string]*schema{}}
	r.schemas[pointer] = s
	node := object(value)

	if annotation := node[extension]; annotation != nil {
		m, err := parseMasking(annotation)
		if err != nil {
			r.problems = append(r.problems, pointer+": "+err.Error())
			m = fullMask
		}
		s.masking = &m
	}
	if ref, ok := node["$ref"].(string); ok {
		target, targetValue := r.resolve(ref)
		location := ""
		if name, ok := strings.CutPrefix(target, "/components/schemas/"); ok && !strings.Contains(name, "/") {
			location = unescape(name)
		}
		s.parts = append(s.parts, definition{location, r.schema(target, targetValue)})
	}
	for _, keyword := range []string{"allOf", "anyOf", "oneOf"} {
		for i, part := range list(node[keyword]) {
			at := pointer + "/" + keyword + "/" + strconv.Itoa(i)
			s.parts = append(s.parts, definition{schema: r.schema(at, part)})
		}
	}
	for _, keyword := range []string{"then", "else"} {
		if part, ok := node[keyword]; ok {
			s.parts = append(s.parts, definition{schema: r.schema(pointer+"/"+keyword, part)})
		}
	}
	properties := object(node["properties"])
	for _, name := range slices.Sorted(maps.Keys(properties)) {
		s.properties[name] = r.schema(pointer+"/properties/"+escape(name), properties[name])
	}
	if items, ok := node["items"]; ok {
		s.items = append(s.items, r.schema(pointer+"/items", items))
	}
	for i, item := range list(node["prefixItems"]) {
		s.items = append(s.items, r.schema(pointer+"/prefixItems/"+strconv.Itoa(i), item))
	}
	return s
}

// deref follows the references of everything that is not a schema.
func (r *reader) deref(pointer string, value any) (string, map[string]any) {
	node := object(value)
	for hops := 0; hops < 10; hops++ {
		ref, ok := node["$ref"].(string)
		if !ok {
			break
		}
		pointer, value = r.resolve(ref)
		node = object(value)
	}
	return pointer, node
}

func (r *reader) resolve(ref string) (string, any) {
	pointer, local := strings.CutPrefix(ref, "#/")
	decoded, err := url.PathUnescape(pointer)
	if !local || err != nil {
		r.fail(fmt.Errorf("unsupported $ref %s: bundle the document into one file", ref))
		return ref, nil
	}
	var value any = r.root
	for key := range strings.SplitSeq(decoded, "/") {
		switch node := value.(type) {
		case map[string]any:
			value = node[unescape(key)]
		case []any:
			i, err := strconv.Atoi(key)
			if err != nil || i < 0 || i >= len(node) {
				value = nil
			} else {
				value = node[i]
			}
		default:
			value = nil
		}
	}
	if value == nil {
		r.fail(fmt.Errorf("$ref %s points at nothing", ref))
	}
	return "/" + decoded, value
}

func (r *reader) fail(err error) {
	if r.err == nil {
		r.err = err
	}
}

// templatePattern turns each {parameter} into a group that matches one path segment.
func templatePattern(template string) (pattern string, names []string) {
	end := 0
	for _, at := range templateParameter.FindAllStringSubmatchIndex(template, -1) {
		pattern += regexp.QuoteMeta(template[end:at[0]]) + "([^/]+)"
		names = append(names, template[at[2]:at[3]])
		end = at[1]
	}
	return pattern + regexp.QuoteMeta(template[end:]), names
}

// baseType is the media type without its parameters, in lower case.
func baseType(contentType string) string {
	mediaType, _, _ := strings.Cut(contentType, ";")
	return strings.ToLower(strings.TrimSpace(mediaType))
}

func escape(key string) string {
	return strings.ReplaceAll(strings.ReplaceAll(key, "~", "~0"), "/", "~1")
}

func unescape(key string) string {
	return strings.ReplaceAll(strings.ReplaceAll(key, "~1", "/"), "~0", "~")
}

// object returns an empty map for anything that is not a mapping. YAML allows keys that are not strings,
// such as the status code 200.
func object(value any) map[string]any {
	switch node := value.(type) {
	case map[string]any:
		return node
	case map[any]any:
		converted := make(map[string]any, len(node))
		for key, item := range node {
			converted[fmt.Sprint(key)] = item
		}
		return converted
	}
	return map[string]any{}
}

func list(value any) []any {
	items, _ := value.([]any)
	return items
}

func text(value any) string {
	if value == nil {
		return ""
	}
	return fmt.Sprint(value)
}
