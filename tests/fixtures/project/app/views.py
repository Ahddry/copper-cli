def show(request, template):
    return render(template % request.name)


def show_again(request, template):
    return render(template % request.name)
