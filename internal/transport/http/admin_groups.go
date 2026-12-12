package http

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	nethttp "net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/Operalith/fortimfa/internal/auth"
	"github.com/Operalith/fortimfa/internal/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
)

const groupMappingsPath = "/admin/directory/groups"
const groupBrowsePageSize = 50

type groupMappingRow struct {
	auth.ADGroup
	Mapping store.ADGroupMapping
}

type groupMappingsPage struct {
	SourceID, SourceName, URL string
	Query, SearchError        string
	RADIUSGroup, SelectedSID  string
	SelectedGroup             string
	Add, Truncated            bool
	Edit                      store.ADGroupMapping
	Mappings                  []store.ADGroupMapping
	Groups                    []groupMappingRow
	Navigation                auditNavigation
}

func groupListURL(sourceID, query string, page int64) string {
	values := url.Values{"source_id": {sourceID}}
	if query != "" {
		values.Set("q", query)
	}
	if page > 1 {
		values.Set("page", strconv.FormatInt(page, 10))
	}
	return groupMappingsPath + "?" + values.Encode()
}

func (s *Server) adminDirectoryGroups(w nethttp.ResponseWriter, r *nethttp.Request) {
	post := r.Method == nethttp.MethodPost
	if !post && r.Method != nethttp.MethodGet {
		w.WriteHeader(nethttp.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Cache-Control", "private, no-store")
	ctx, cancel := context.WithTimeout(r.Context(), 14*time.Second)
	defer cancel()
	id := r.FormValue("source_id")
	if uuid.Validate(id) != nil {
		nethttp.NotFound(w, r)
		return
	}
	source, err := s.cfg.Store.DirectorySourceByID(ctx, id)
	if errors.Is(err, store.ErrNotFound) || (err == nil && source.Type != "active_directory") {
		nethttp.NotFound(w, r)
		return
	}
	if err != nil {
		nethttp.Error(w, "AD source unavailable.", nethttp.StatusServiceUnavailable)
		return
	}
	mappings, err := s.cfg.Store.ADGroupMappings(ctx, id)
	if err != nil {
		nethttp.Error(w, "Group mappings unavailable.", nethttp.StatusServiceUnavailable)
		return
	}

	action := r.FormValue("action")
	page := groupMappingsPage{
		SourceID: id, SourceName: source.Name, Query: strings.TrimSpace(r.FormValue("q")),
		SelectedSID: r.FormValue("ad_group"), Mappings: mappings,
	}
	page.Add = (!post && page.SelectedSID != "") || (post && action == "add")
	if len(page.Query) > 254 || strings.IndexFunc(page.Query, unicode.IsControl) >= 0 {
		page.SearchError = "Enter a group search of up to 254 bytes."
		page.Query = ""
	}
	number := auditPageNumber(r.FormValue("page"))
	page.URL = groupListURL(id, page.Query, number)
	if mappingID := r.FormValue("mapping_id"); mappingID != "" {
		index := slices.IndexFunc(mappings, func(m store.ADGroupMapping) bool { return m.ID == mappingID })
		if index < 0 {
			nethttp.NotFound(w, r)
			return
		}
		page.Edit = mappings[index]
		page.RADIUSGroup = page.Edit.RADIUSGroup
	}
	data := s.basePage(r, "RADIUS group mappings")
	render := func(status int, problem string) {
		if page.SearchError == "" {
			listCtx, cancel := context.WithTimeout(ctx, 9*time.Second)
			groups, truncated, err := s.cfg.Auth.ListADGroups(listCtx, source, page.Query)
			cancel()
			if err != nil {
				page.SearchError = err.Error()
			} else {
				page.Truncated = truncated
				lastPage := int64(max(1, (len(groups)+groupBrowsePageSize-1)/groupBrowsePageSize))
				current := min(number, lastPage)
				page.URL = groupListURL(id, page.Query, current)
				page.Navigation.Number = current
				if current > 1 {
					page.Navigation.Previous = groupListURL(id, page.Query, current-1)
				}
				if current < lastPage {
					page.Navigation.Next = groupListURL(id, page.Query, current+1)
				}
				bySID := make(map[string]store.ADGroupMapping, len(mappings))
				for _, mapping := range mappings {
					bySID[base64.RawURLEncoding.EncodeToString(mapping.ADGroupSID)] = mapping
				}
				start := int(current-1) * groupBrowsePageSize
				for _, group := range groups[start:min(start+groupBrowsePageSize, len(groups))] {
					page.Groups = append(page.Groups, groupMappingRow{ADGroup: group, Mapping: bySID[group.ID]})
				}
				if page.Add && page.SelectedGroup == "" {
					if i := slices.IndexFunc(groups, func(group auth.ADGroup) bool { return group.ID == page.SelectedSID }); i >= 0 {
						page.SelectedGroup = groups[i].Name
					}
				}
			}
		}
		if page.Add && page.SelectedGroup == "" {
			page.Add = false
			if problem == "" {
				problem = "Select an available AD security group from the list."
			}
		}
		if page.Add && !post {
			page.RADIUSGroup = page.SelectedGroup
		}
		if page.Navigation.Number == 0 {
			page.Navigation.Number = number
		}
		data.GroupMappings = page
		data.Error = problem
		if !post && r.URL.Query().Get("unmapped") == "1" {
			data.Notice = "AD group unmapped."
		}
		if !post && r.URL.Query().Get("saved") == "1" {
			data.Notice = "Group mappings updated."
			q := r.URL.Query()
			registered, registeredErr := strconv.Atoi(q.Get("registered"))
			existing, existingErr := strconv.Atoi(q.Get("existing"))
			conflicts, conflictsErr := strconv.Atoi(q.Get("conflicts"))
			if registeredErr == nil && existingErr == nil && conflictsErr == nil && registered >= 0 && existing >= 0 && conflicts >= 0 {
				data.Notice = fmt.Sprintf("Group members: %d registered, %d already registered, %d username conflicts.", registered, existing, conflicts)
			}
		}
		s.render(w, status, "group-mappings", data)
	}
	if !post {
		render(nethttp.StatusOK, "")
		return
	}
	switch action {
	case "add", "update":
		page.RADIUSGroup = strings.TrimSpace(r.FormValue("radius_group"))
		if page.RADIUSGroup == "" || len(page.RADIUSGroup) > store.MaxRADIUSGroupBytes ||
			strings.IndexFunc(page.RADIUSGroup, unicode.IsControl) >= 0 {
			render(nethttp.StatusBadRequest, "Enter a RADIUS group name of 1 to 247 bytes.")
			return
		}
	case "delete", "register":
	default:
		nethttp.Error(w, "Invalid mapping action.", nethttp.StatusBadRequest)
		return
	}
	mapping := page.Edit
	var registration store.ADGroupRegistration
	registering := action == "add" || action == "register"
	if registering {
		sid := page.SelectedSID
		if action == "register" {
			if mapping.ID == "" {
				nethttp.NotFound(w, r)
				return
			}
			sid = base64.RawURLEncoding.EncodeToString(mapping.ADGroupSID)
			page.Edit = store.ADGroupMapping{}
		}
		group, members, lookupErr := s.cfg.Auth.ADGroupEnrollment(ctx, source, sid)
		if lookupErr != nil {
			render(nethttp.StatusBadRequest, lookupErr.Error())
			return
		}
		if action == "add" {
			page.SelectedGroup = group.ADGroupName
			mapping = group
			mapping.RADIUSGroup = page.RADIUSGroup
		}
		registration, err = s.cfg.Store.RegisterADGroupMembers(ctx, source, mapping, members)
	} else {
		if mapping.ID == "" {
			nethttp.NotFound(w, r)
			return
		}
		if action == "update" {
			err = s.cfg.Store.UpdateADGroupMapping(ctx, id, mapping.ID, r.FormValue("previous_name"), page.RADIUSGroup)
			mapping.RADIUSGroup = page.RADIUSGroup
		} else {
			err = s.cfg.Store.DeleteADGroupMapping(ctx, id, mapping.ID, r.FormValue("previous_name"), deletionActor(r))
			if err == nil {
				nethttp.Redirect(w, r, page.URL+"&unmapped=1", nethttp.StatusSeeOther)
				return
			}
		}
	}
	if err != nil {
		var dbErr *pgconn.PgError
		switch {
		case errors.Is(err, store.ErrNotFound), errors.Is(err, store.ErrDirectoryChanged):
			nethttp.Error(w, "This mapping changed. Reopen it before retrying.", nethttp.StatusConflict)
		case errors.As(err, &dbErr) && dbErr.Code == "23505":
			render(nethttp.StatusConflict, "This AD group already has a mapping.")
		default:
			render(nethttp.StatusInternalServerError, "Unable to save the RADIUS group mapping.")
		}
		return
	}

	details := map[string]any{"ad_group": mapping.ADGroupName, "radius_group": mapping.RADIUSGroup}
	result := url.Values{"saved": {"1"}}
	if registering {
		details["registered"], details["existing"], details["conflicts"] = registration.Registered, registration.Existing, registration.Conflicts
		result.Set("registered", strconv.Itoa(registration.Registered))
		result.Set("existing", strconv.Itoa(registration.Existing))
		result.Set("conflicts", strconv.Itoa(registration.Conflicts))
	}
	_ = s.cfg.Store.Audit(ctx, "admin", data.Actor.ID, "directory.group_mapping."+action, "directory_source", id, "success", remoteIP(r), details)
	nethttp.Redirect(w, r, page.URL+"&"+result.Encode(), nethttp.StatusSeeOther)
}
