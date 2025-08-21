from django.urls import path
from . import views

urlpatterns = [
    path('signup/', views.signup),
    path('verify/', views.verify_email),
    path('resend/', views.resend_code),
    path('login/', views.login),
    path('logout/', views.logout),
    path('profile/', views.profile),
]